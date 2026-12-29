package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/config"
	"sentrix/internal/store/postgres"
)

const (
	firstRetry    = 5 * time.Second
	lastRetry     = 5 * time.Minute
	maxRetryAfter = time.Hour
)

// Sent and failed attempts are counted. A failed one is always repeated.
var notificationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "notifications_total",
	Help: "Attempts to send a notification, by result (sent or failed). A failed one is repeated until it is sent.",
}, []string{"status"})

type channel interface {
	send(ctx context.Context, n postgres.Notification) error
}

// Sender sends the notifications in the outbox.
type Sender struct {
	channels map[string]channel
	log      *slog.Logger
	poll     time.Duration // how often to look for new notifications
	pause    time.Duration // after each message; Slack takes one per second
	retry    time.Duration // after the first failure, then twice as long each time
}

// New returns a sender for the configured channels, of which there may be none.
func New(cfg config.Notify, log *slog.Logger) (*Sender, error) {
	s := &Sender{channels: map[string]channel{}, log: log, poll: 2 * time.Second, pause: time.Second, retry: firstRetry}
	var allowed []netip.Prefix
	for text := range strings.SplitSeq(cfg.AllowedNetworks, ",") {
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		p, err := netip.ParsePrefix(text)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("notify.allowed_networks: %q is not a network such as 10.1.2.0/24", text)
		}
		allowed = append(allowed, p)
	}
	client := newClient(allowed)
	if cfg.SlackURL != "" {
		if !usable(cfg.SlackURL) {
			return nil, errors.New("notify.slack_url must look like https://hooks.slack.com/services/T000/B000/XXXX")
		}
		s.channels["slack"] = &slackChannel{client, cfg.SlackURL}
	}
	if cfg.WebhookURL != "" {
		if !usable(cfg.WebhookURL) {
			return nil, errors.New("notify.webhook_url must look like https://host/path")
		}
		key, err := signingKey(cfg.WebhookSecret)
		if err != nil {
			return nil, err
		}
		s.channels["webhook"] = &webhookChannel{client, cfg.WebhookURL, key}
	}
	return s, nil
}

// usable demands HTTPS, because an alert says a lot about the network.
func usable(target string) bool {
	u, err := url.Parse(target)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// Channels returns the names of the configured channels.
func (s *Sender) Channels() []string {
	var names []string
	for name := range s.channels {
		names = append(names, name)
	}
	return names
}

// Run sends notifications until ctx is done. The channels don't wait for each other.
func (s *Sender) Run(ctx context.Context, outbox *postgres.Detections) {
	var wg sync.WaitGroup
	for name, c := range s.channels {
		wg.Go(func() {
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case <-time.After(s.next(ctx, outbox, name, c)):
				}
			}
		})
	}
	wg.Wait()
}

// next sends one notification, if there is any, and returns how long to wait
// before the one after that.
func (s *Sender) next(ctx context.Context, outbox *postgres.Detections, name string, c channel) (wait time.Duration) {
	wait = s.poll
	// A shutdown doesn't interrupt it: nobody would know whether the message arrived.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*sendTimeout)
	defer cancel()
	_, err := outbox.SendNext(ctx, name, func(n postgres.Notification) (time.Duration, error) {
		err := c.send(ctx, n)
		if err == nil {
			notificationsTotal.WithLabelValues("sent").Inc()
			s.log.Info("notification sent", "channel", name, "alert_id", n.Alert.ID, "failed_attempts", n.Attempts)
			wait = s.pause
			return 0, nil
		}
		notificationsTotal.WithLabelValues("failed").Inc()
		again := s.delay(n.Attempts)
		var f *failure
		if errors.As(err, &f) && f.refused {
			wait = s.pause // the others may still get through
		} else {
			if f != nil {
				again = max(again, f.retryAfter)
			}
			wait = again // the whole channel has a problem
		}
		s.log.Warn("notification not sent, will retry", "channel", name, "alert_id", n.Alert.ID, "failed_attempts", n.Attempts+1, "retry_in", again.String(), "error", err)
		return again, err
	})
	if err != nil {
		s.log.Error("can't use the outbox, will retry", "channel", name, "error", err)
		return max(wait, s.poll)
	}
	return wait
}

func (s *Sender) delay(attempts int) time.Duration {
	return min(s.retry<<min(attempts, 20), lastRetry)
}
