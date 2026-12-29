package syslog

import (
	"context"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/semaphore"

	"sentrix/internal/envelope"
)

const (
	pipeBytes     = 32 << 20 // what one pipe may hold in memory
	eventOverhead = 1 << 10  // added to the size of each message
	batchEvents   = envelope.MaxBatchEvents
	batchBytes    = 4 << 20
	batchWait     = 100 * time.Millisecond

	publishTimeout = 15 * time.Second
	retryDelay     = time.Second
)

// Publish stores all events durably, or returns an error. It gets the same events
// again after an error.
type Publish func(ctx context.Context, events []envelope.Received) error

// pipe moves events to the queue in batches. It keeps them in memory until the queue
// has them, so its size is limited.
type pipe struct {
	name    string
	events  chan envelope.Received
	room    *semaphore.Weighted
	publish Publish
	log     *slog.Logger
	retry   time.Duration
	held    prometheus.Gauge
}

func newPipe(name string, size int64, publish Publish, log *slog.Logger) *pipe {
	return &pipe{
		name: name, publish: publish, log: log, retry: retryDelay, room: semaphore.NewWeighted(size),
		// Enough for the smallest events, so that only the bytes count.
		events: make(chan envelope.Received, size/eventOverhead),
		held:   bufferBytes.WithLabelValues(name),
	}
}

func sizeOf(e *envelope.Received) int64 { return int64(len(e.Envelope.Raw)) + eventOverhead }

// add waits until there is room for the event. It returns false if ctx ends first.
func (p *pipe) add(ctx context.Context, e envelope.Received) bool {
	if p.room.Acquire(ctx, sizeOf(&e)) != nil {
		return false
	}
	p.put(e)
	return true
}

// tryAdd returns false if there is no room.
func (p *pipe) tryAdd(e envelope.Received) bool {
	if !p.room.TryAcquire(sizeOf(&e)) {
		return false
	}
	p.put(e)
	return true
}

func (p *pipe) put(e envelope.Received) {
	p.held.Add(float64(sizeOf(&e)))
	p.events <- e
}

// run publishes until close has been called and everything is in the queue. When ctx
// ends, it gives up what is left and returns how many events that was.
func (p *pipe) run(ctx context.Context) (lost int) {
	for {
		batch, size := p.batch()
		if len(batch) == 0 {
			return lost
		}
		if !p.store(ctx, batch) {
			lost += len(batch)
		}
		p.held.Sub(float64(size))
		p.room.Release(size)
	}
}

func (p *pipe) close() { close(p.events) }

// batch waits for an event and takes those that follow shortly after. It is empty
// once the pipe has been closed and has nothing left.
func (p *pipe) batch() (batch []envelope.Received, size int64) {
	first, ok := <-p.events
	if !ok {
		return nil, 0
	}
	batch, size = append(batch, first), sizeOf(&first)
	timeout := time.NewTimer(batchWait)
	defer timeout.Stop()
	for len(batch) < batchEvents && size < batchBytes {
		select {
		case e, ok := <-p.events:
			if !ok {
				return batch, size
			}
			batch = append(batch, e)
			size += sizeOf(&e)
		case <-timeout.C:
			return batch, size
		}
	}
	return batch, size
}

// store repeats a batch until the queue has it. It returns false if ctx ends first.
func (p *pipe) store(ctx context.Context, batch []envelope.Received) bool {
	for failed := false; ctx.Err() == nil; failed = true {
		attempt, cancel := context.WithTimeout(ctx, publishTimeout)
		err := p.publish(attempt, batch)
		cancel()
		if err == nil {
			eventsTotal.WithLabelValues(p.name).Add(float64(len(batch)))
			if failed {
				p.log.Info("the queue accepts syslog again", "transport", p.name)
			}
			return true
		}
		publishFailures.Inc()
		if !failed {
			p.log.Error("can't queue syslog, will keep trying", "transport", p.name, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(p.retry):
		}
	}
	return false
}
