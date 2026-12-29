package processor

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/envelope"
	"sentrix/internal/processor/parsers"
	"sentrix/internal/queue"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

const (
	maxBatch      = 5000
	maxBatchBytes = 32 << 20
	batchWait     = time.Second
	insertTimeout = 30 * time.Second // must stay below queue.AckWait
	retryDelay    = 5 * time.Second
)

var (
	eventsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "processor_events_total",
		Help: "Events taken off the queue for good, by source type and result (ok, partial or failed parsing, or dlq).",
	}, []string{"source_type", "status"})
	insertFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "processor_insert_failures_total",
		Help: "Batches ClickHouse didn't accept. They stay queued and are retried.",
	})
	dlqMessages = promauto.NewCounter(prometheus.CounterOpts{
		Name: "dlq_messages_total",
		Help: "Messages moved to the dead-letter stream.",
	})
	ingestDelay = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "ingest_delay_seconds",
		Help:    "Time from collection on the agent to storage in ClickHouse.",
		Buckets: []float64{.5, 1, 2, 3, 5, 10, 30, 60, 300, 1800, 3600, 21600, 86400},
	})
)

// Processor moves events from the queue to ClickHouse.
type Processor struct {
	queue  *queue.Queue
	events *clickhouse.Events
	log    *slog.Logger
	maxAge time.Duration
	parse  func(envelope.Envelope) (schema.Event, error)
	enrich func(*schema.Event)
	retry  time.Duration
}

// New returns a processor. enrich adds to an event what isn't in its log line; it
// must be quick and can't fail. With backfill the processor accepts event times as
// old as the retention period, for loading historical logs.
func New(q *queue.Queue, events *clickhouse.Events, enrich func(*schema.Event), log *slog.Logger, backfill bool) *Processor {
	p := &Processor{queue: q, events: events, log: log, maxAge: liveMaxAge, parse: parsers.Parse, enrich: enrich, retry: retryDelay}
	if backfill {
		p.maxAge = retainedAge
	}
	return p
}

// Run processes events until ctx is done. A batch that has started is finished.
func (p *Processor) Run(ctx context.Context) {
	for ctx.Err() == nil {
		batch, err := p.queue.Consumer().Fetch(maxBatch, jetstream.FetchMaxWait(batchWait), jetstream.FetchMaxBytes(maxBatchBytes))
		var msgs []jetstream.Msg
		if err == nil {
			for m := range batch.Messages() {
				msgs = append(msgs, m)
			}
			err = batch.Error()
		}
		if len(msgs) > 0 {
			// Not cancelled by a shutdown, so that finished work is acknowledged.
			if !p.handle(context.WithoutCancel(ctx), msgs) {
				p.wait(ctx)
			}
		} else if err != nil && ctx.Err() == nil {
			p.log.Warn("can't fetch from the queue, retrying", "error", err)
			p.wait(ctx)
		}
		if err := p.queue.Trim(ctx); err != nil && ctx.Err() == nil {
			p.log.Warn("can't delete finished events from the queue, will retry", "error", err)
		}
	}
}

func (p *Processor) wait(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(p.retry):
	}
}

// handle stores one batch. It acknowledges messages only after ClickHouse has
// accepted them. If that fails it puts them back and returns false.
func (p *Processor) handle(ctx context.Context, msgs []jetstream.Msg) bool {
	now := time.Now().UTC()
	rows := make([]schema.Event, 0, len(msgs))
	stored := make([]jetstream.Msg, 0, len(msgs))
	for _, m := range msgs {
		row, err := p.convert(m.Data(), now)
		if err != nil {
			p.deadLetter(ctx, m, err)
			continue
		}
		rows = append(rows, row)
		stored = append(stored, m)
	}
	if len(rows) == 0 {
		return true
	}

	insertCtx, cancel := context.WithTimeout(ctx, insertTimeout)
	defer cancel()
	if err := p.events.Insert(insertCtx, rows); err != nil {
		insertFailures.Inc()
		p.log.Error("ClickHouse didn't accept the batch, will retry", "events", len(rows), "error", err)
		for _, m := range stored {
			p.check("return message to the queue", m.NakWithDelay(p.retry))
		}
		return false
	}
	for i, m := range stored {
		// If this is lost the event is delivered and stored again, which
		// queries deduplicate.
		p.check("acknowledge message", m.Ack())
		eventsTotal.WithLabelValues(sourceLabel(rows[i].SourceType), rows[i].ParseStatus).Inc()
		ingestDelay.Observe(max(0, now.Sub(rows[i].CollectedAt).Seconds()))
	}
	return true
}

var (
	errDecode = errors.New("message can't be decoded")
	errPanic  = errors.New("parser crashed")
)

// convert turns a queued message into a row. An error means the message can
// never be processed; a line that doesn't parse is still a row.
func (p *Processor) convert(data []byte, now time.Time) (row schema.Event, err error) {
	defer func() {
		if r := recover(); r != nil {
			// The panic value could quote the log line, so log only the stack.
			p.log.Error("parser crashed", "stack", string(debug.Stack()))
			err = errPanic
		}
	}()
	var rec envelope.Received
	if json.Unmarshal(data, &rec) != nil || rec.AgentID == "" || rec.ReceivedAt.IsZero() {
		return schema.Event{}, errDecode
	}
	parse := p.parse
	if rec.Sender.IsValid() {
		parse = parsers.ParseSyslog
	}
	parsed, parseErr := parse(rec.Envelope)
	row = normalise(rec, parsed, parseErr, now, p.maxAge)
	p.enrich(&row)
	return row, nil
}

func (p *Processor) deadLetter(ctx context.Context, m jetstream.Msg, reason error) {
	ctx, cancel := context.WithTimeout(ctx, insertTimeout)
	defer cancel()
	if err := p.queue.DeadLetter(ctx, m, reason.Error()); err != nil {
		p.log.Error("can't move message to the dead-letter stream, will retry", "error", err)
		p.check("return message to the queue", m.NakWithDelay(p.retry))
		return
	}
	p.log.Warn("message moved to the dead-letter stream", "reason", reason)
	dlqMessages.Inc()
	eventsTotal.WithLabelValues("other", "dlq").Inc()
}

func (p *Processor) check(action string, err error) {
	if err != nil {
		p.log.Warn("can't "+action+", it will be delivered again", "error", err)
	}
}

// sourceLabel keeps agent-supplied text out of metric labels.
func sourceLabel(sourceType string) string {
	if parsers.Known(sourceType) {
		return sourceType
	}
	return "other"
}
