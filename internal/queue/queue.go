package queue

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/synadia-io/orbit.go/jetstreamext"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
)

const (
	defaultMaxBytes = 8 << 30
	dlqMaxBytes     = 1 << 30
	dlqMaxAge       = 30 * 24 * time.Hour

	// AckWait is how long the processor may hold a message before JetStream
	// delivers it again.
	AckWait = 60 * time.Second
	// maxAckPending bounds how many messages wait for ClickHouse at once.
	maxAckPending = 20_000
)

// Options change the defaults. Tests use them to get small, isolated streams.
type Options struct {
	Namespace   string // put before stream names and subjects
	MaxBytes    int64
	DLQMaxBytes int64
}

// Queue is the durable buffer between the gateway and the processor.
type Queue struct {
	js       jetstream.JetStream
	events   jetstream.Stream
	consumer jetstream.Consumer // the processor's
	subject  string             // prefix of all event subjects
	dlq      string             // subject of the dead-letter stream
	trimmed  uint64             // Trim has deleted everything up to this sequence number
}

// Connect opens a NATS connection that keeps trying to reconnect.
func Connect(cfg config.NATS, log *slog.Logger) (*nats.Conn, error) {
	nc, err := nats.Connect(cfg.URL,
		nats.Name("siem"),
		nats.UserInfo(cfg.User, cfg.Password),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				log.Warn("lost connection to NATS", "error", err)
			}
		}),
		nats.ReconnectHandler(func(*nats.Conn) { log.Info("reconnected to NATS") }),
	)
	if err != nil {
		return nil, fmt.Errorf("connect to NATS: %w", err)
	}
	return nc, nil
}

// Open creates or updates the streams and the processor's consumer.
func Open(ctx context.Context, nc *nats.Conn, opts Options) (*Queue, error) {
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, err
	}
	name, subject := "EVENTS", "events"
	if opts.Namespace != "" {
		name, subject = opts.Namespace+"_EVENTS", opts.Namespace+".events"
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = defaultMaxBytes
	}
	if opts.DLQMaxBytes == 0 {
		opts.DLQMaxBytes = dlqMaxBytes
	}
	events, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     name,
		Subjects: []string{subject + ".raw.>"},
		Storage:  jetstream.FileStorage,
		// Trim deletes finished events. WorkQueue retention would do that by itself,
		// but it flushes every single deletion to disk, which is too slow.
		Retention: jetstream.LimitsPolicy,
		// When full, refuse new events so the agents hold them. The default
		// policy would silently delete the oldest ones. For the same reason
		// there is no maximum age.
		Discard:  jetstream.DiscardNew,
		MaxBytes: opts.MaxBytes,
		// One flush to disk per batch instead of one per event.
		AllowAtomicPublish: true,
	})
	if err != nil {
		return nil, fmt.Errorf("create stream %s: %w", name, err)
	}
	_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     name + "_DLQ",
		Subjects: []string{subject + ".dlq"},
		Storage:  jetstream.FileStorage,
		Discard:  jetstream.DiscardOld,
		MaxBytes: opts.DLQMaxBytes,
		MaxAge:   dlqMaxAge,
	})
	if err != nil {
		return nil, fmt.Errorf("create stream %s_DLQ: %w", name, err)
	}
	consumer, err := events.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:       "processor",
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       AckWait,
		MaxDeliver:    -1,
		MaxAckPending: maxAckPending,
	})
	if err != nil {
		return nil, fmt.Errorf("create consumer: %w", err)
	}
	return &Queue{js: js, events: events, consumer: consumer, subject: subject + ".raw.", dlq: subject + ".dlq"}, nil
}

// Subject returns the subject that events of a source type are published on.
func (q *Queue) Subject(sourceType string) string { return q.subject + subjectToken(sourceType) }

// Publish stores all events and returns nil only once JetStream has written
// every one of them to disk. After an error some events may be stored, so the
// caller must retry them all; the event ID removes the duplicates.
func (q *Queue) Publish(ctx context.Context, events []envelope.Received) error {
	msgs := make([]*nats.Msg, len(events))
	for i, e := range events {
		data, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		msgs[i] = nats.NewMsg(q.Subject(e.Envelope.SourceType))
		msgs[i].Data = data
		msgs[i].Header.Set(nats.MsgIdHdr, e.Envelope.EventID)
	}
	_, err := jetstreamext.PublishMsgBatch(ctx, q.js, msgs)
	var apiErr jetstream.JetStreamError
	if errors.As(err, &apiErr) && apiErr.APIError() != nil && apiErr.APIError().ErrorCode == jetstreamext.JSErrCodeBatchPublishDuplicateMsgID {
		// The agent is retrying a batch that was stored, at least in part. An
		// atomic batch is refused as a whole then, so send the events one by one:
		// JetStream acknowledges the ones it has and stores the others.
		return q.publishEach(ctx, msgs)
	}
	if err != nil {
		return fmt.Errorf("publish batch: %w", err)
	}
	return nil
}

func (q *Queue) publishEach(ctx context.Context, msgs []*nats.Msg) error {
	acks := make([]jetstream.PubAckFuture, len(msgs))
	for i, m := range msgs {
		ack, err := q.js.PublishMsgAsync(m)
		if err != nil {
			return fmt.Errorf("publish event: %w", err)
		}
		acks[i] = ack
	}
	for _, ack := range acks {
		select {
		case <-ack.Ok():
		case err := <-ack.Err():
			return fmt.Errorf("publish event: %w", err)
		case <-ctx.Done():
			return fmt.Errorf("publish event: %w", ctx.Err())
		}
	}
	return nil
}

// Consumer returns the processor's durable consumer. It redelivers a message
// until it is acknowledged, without limit.
func (q *Queue) Consumer() jetstream.Consumer { return q.consumer }

// Trim deletes the events that the processor has finished, up to the first one
// that it hasn't. Until then they count towards the size limit, so call it
// regularly, even when no events arrive: a full queue refuses the event that
// would otherwise trigger the next call. Not safe for concurrent use.
func (q *Queue) Trim(ctx context.Context) error {
	info, err := q.consumer.Info(ctx)
	if err != nil {
		return fmt.Errorf("read the consumer's progress: %w", err)
	}
	// Every event up to the floor is acknowledged.
	floor := info.AckFloor.Stream
	if floor == q.trimmed {
		return nil
	}
	if err := q.events.Purge(ctx, jetstream.WithPurgeSequence(floor+1)); err != nil {
		return fmt.Errorf("delete finished events: %w", err)
	}
	q.trimmed = floor
	return nil
}

// DeadLetter moves a message that can never be processed to the dead-letter
// stream. It ends the original only after the copy is stored. Never call it for
// an infrastructure failure.
func (q *Queue) DeadLetter(ctx context.Context, m jetstream.Msg, reason string) error {
	dead := nats.NewMsg(q.dlq)
	dead.Data = m.Data()
	dead.Header.Set("Siem-Reason", reason)
	dead.Header.Set("Siem-Subject", m.Subject())
	if _, err := q.js.PublishMsg(ctx, dead); err != nil {
		return fmt.Errorf("publish to dead-letter stream: %w", err)
	}
	return m.TermWithReason(reason)
}

// Pending returns how many events aren't in ClickHouse yet.
func (q *Queue) Pending(ctx context.Context) (uint64, error) {
	info, err := q.consumer.Info(ctx)
	if err != nil {
		return 0, err
	}
	return info.NumPending + uint64(max(0, info.NumAckPending)), nil
}

// subjectToken makes a source type safe to use in a subject. Characters outside
// [a-z0-9_.] become "_", as do dots that would leave an empty token.
func subjectToken(sourceType string) string {
	parts := strings.Split(strings.ToLower(sourceType), ".")
	for i, p := range parts {
		if p == "" {
			parts[i] = "_"
			continue
		}
		parts[i] = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
				return r
			}
			return '_'
		}, p)
	}
	return strings.Join(parts, ".")
}
