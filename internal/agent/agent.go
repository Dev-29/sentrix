package agent

import (
	"context"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/enroll"
	"sentrix/internal/agent/eventlog"
	"sentrix/internal/agent/sender"
	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/locate"
	"sentrix/internal/metrics"
)

const (
	maxBatchBytes  = 1 << 20
	maxBatch       = 500
	heartbeatEvery = 30 * time.Second
	storeRetry     = 10 * time.Second
	identityCheck  = 10 * time.Minute
)

var (
	truncatedEvents = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agent_events_truncated_total",
		Help: "Lines and journal entries over 256 KB that were cut.",
	})
	quarantined = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agent_events_quarantined_total",
		Help: "Events the gateway refused for good. They are kept in the agent's state file.",
	})
	gaps = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agent_file_gaps_total",
		Help: "Log files that were truncated or disappeared before the agent is known to have read all of them.",
	})
	journalGaps = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agent_journal_gaps_total",
		Help: "Times that entries of the journal were deleted before the agent had read them, or couldn't be read.",
	})
	eventlogGaps = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agent_eventlog_gaps_total",
		Help: "Times that events of a Windows channel were deleted before the agent had read them, or couldn't be read.",
	})
	bufferBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "agent_buffer_bytes",
		Help: "Compressed size of the events waiting on disk, including quarantined ones.",
	})
)

// Run follows every configured input and delivers its events until ctx is done.
func Run(ctx context.Context, cfg config.Agent, log *slog.Logger) error {
	identity, err := enroll.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	store, err := buffer.Open(cfg.StateDir, int64(cfg.BufferMaxMB)<<20)
	if err != nil {
		return err
	}
	defer store.Close() //nolint:errcheck // every write is already synced

	log.Info("agent started", "agent_id", identity.AgentID, "inputs", len(cfg.Inputs))
	send := sender.New(cfg.ServerURL, identity.TLS(), locate.NewDialer(identity.CAFingerprint(), log), log)
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return metrics.Serve(ctx, cfg.MetricsAddr) })
	group.Go(func() error { trackBuffer(ctx, store); return nil })
	group.Go(func() error { deliver(ctx, store, send.Send, log); return nil })
	group.Go(func() error { heartbeats(ctx, store, cfg.HostName, send.Heartbeat, log); return nil })
	group.Go(func() error { keepIdentity(ctx, identity, cfg.StateDir, send, log); return nil })
	for _, in := range cfg.Inputs {
		records := &recordFollower{agentID: identity.AgentID, hostName: cfg.HostName, store: store, log: log, timing: normalTiming}
		switch in.Type {
		case config.InputJournald:
			records.sourceType, records.sourceID = journald, journald
			records.source = &journalSource{command: "journalctl", log: log, gaps: journalGaps}
			group.Go(func() error { records.run(ctx); return nil })
		case config.InputEventlog:
			group.Go(func() error {
				events, err := eventlog.Open(in.Channel)
				if err != nil {
					return err
				}
				records.sourceType, records.sourceID = windowsEventlog, in.Channel
				records.source = &eventlogSource{channel: in.Channel, events: events, log: log, gaps: eventlogGaps}
				records.run(ctx)
				return nil
			})
		default:
			f := &follower{agentID: identity.AgentID, hostName: cfg.HostName, input: in, store: store, log: log, gaps: gaps, timing: normalTiming}
			group.Go(func() error { f.run(ctx); return nil })
		}
	}
	if err := group.Wait(); err != nil {
		return err
	}
	log.Info("agent stopped")
	return nil
}

// deliver sends buffered batches, oldest first. A batch leaves the buffer only
// once the gateway has confirmed all of it.
func deliver(ctx context.Context, store *buffer.Store, send func(context.Context, []byte) ([]envelope.Envelope, error), log *slog.Logger) {
	for ctx.Err() == nil {
		changed := store.Changed()
		id, batch, err := store.Oldest()
		if err == nil && batch == nil {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		var refused []envelope.Envelope
		if err == nil {
			refused, err = send(ctx, batch)
		}
		if err == nil {
			err = store.Remove(id, refused)
		}
		if err == nil {
			quarantined.Add(float64(len(refused)))
		} else if ctx.Err() == nil {
			log.Error("can't deliver a buffered batch, will retry", "error", err)
			sleep(ctx, storeRetry)
		}
	}
}

func trackBuffer(ctx context.Context, store *buffer.Store) {
	for ctx.Err() == nil {
		changed := store.Changed()
		bufferBytes.Set(float64(store.Bytes()))
		select {
		case <-ctx.Done():
		case <-changed:
		}
	}
}

// heartbeats reports the agent's state at once and then every 30 seconds. A
// missed one isn't repeated, because the next one says more.
func heartbeats(ctx context.Context, store *buffer.Store, hostName string, send func(context.Context, envelope.Heartbeat) error, log *slog.Logger) {
	tick := time.NewTicker(heartbeatEvery)
	defer tick.Stop()
	for ctx.Err() == nil {
		bytes, limit, lastEvent, err := store.Usage()
		if err == nil {
			err = send(ctx, envelope.Heartbeat{
				Version: buildinfo.Version(), HostName: hostName,
				BufferBytes: bytes, BufferMaxBytes: limit, LastEventAt: lastEvent,
			})
		}
		if err != nil && ctx.Err() == nil {
			log.Warn("heartbeat failed", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

// keepIdentity renews the certificate when it is due. It has a month to succeed,
// and tries again at every check.
func keepIdentity(ctx context.Context, identity *enroll.Identity, stateDir string, send *sender.Sender, log *slog.Logger) {
	for ctx.Err() == nil {
		if now := time.Now(); now.After(identity.Expires()) {
			log.Error("the agent's certificate has expired, no logs are being delivered: enrol this host again", "expired", identity.Expires())
		} else if now.After(identity.RenewAt()) {
			renewed, err := identity.Renew(ctx, send.Renew)
			if err == nil {
				// Without the new certificate on disk, a restart would need the old one.
				err = renewed.Save(stateDir)
			}
			if err == nil {
				identity = renewed
				send.SetTLS(identity.TLS())
				log.Info("certificate renewed", "expires", identity.Expires())
			} else if ctx.Err() == nil {
				log.Error("can't renew the certificate, will retry", "expires", identity.Expires(), "error", err)
			}
		}
		sleep(ctx, identityCheck)
	}
}
