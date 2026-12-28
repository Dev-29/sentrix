package agent

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/input"
	"sentrix/internal/agent/sender"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/metrics"
	"sentrix/internal/pki"
)

const (
	pollInterval  = 250 * time.Millisecond
	maxBatchBytes = 1 << 20
	maxBatch      = 500
	batchAge      = 2 * time.Second
)

var truncated = promauto.NewCounter(prometheus.CounterOpts{
	Name: "agent_events_truncated_total",
	Help: "Lines over 256 KB that were cut.",
})

// Run follows every configured file until ctx is done or one of them fails.
func Run(ctx context.Context, cfg config.Agent, log *slog.Logger) error {
	tlsConfig, agentID, err := pki.ClientTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
	if err != nil {
		return err
	}
	store, err := buffer.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	defer store.Close() //nolint:errcheck // every write is already synced

	log.Info("agent started", "agent_id", agentID, "inputs", len(cfg.Inputs))
	send := sender.New(cfg.ServerURL, tlsConfig, store.Quarantine, log)
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return metrics.Serve(ctx, cfg.MetricsAddr) })
	for _, in := range cfg.Inputs {
		f := &follower{agentID: agentID, hostName: cfg.HostName, input: in, store: store, send: send.Send, batchAge: batchAge}
		group.Go(func() error { return f.run(ctx) })
	}
	if err := group.Wait(); err != nil {
		return err
	}
	log.Info("agent stopped")
	return nil
}

// follower ships one file. It reads the next batch only after the current one is
// durable, so a slow or absent server stops the reading.
type follower struct {
	agentID, hostName string
	input             config.Input
	store             *buffer.Store
	send              func(context.Context, []envelope.Envelope) error
	batchAge          time.Duration // how long a batch may wait for more lines
}

func (f *follower) run(ctx context.Context) error {
	mark, err := f.store.Bookmark(f.input.Path)
	if err != nil {
		return err
	}
	file, err := input.OpenFile(f.input.Path, mark.Offset)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer file.Close() //nolint:errcheck // read-only file

	for {
		batch, end, err := f.collect(ctx, file, mark.GenerationID)
		if ctx.Err() != nil {
			return nil // what wasn't sent is read again at the next start
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", f.input.Path, err)
		}
		if err := f.send(ctx, batch); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		mark.Offset = end
		if err := f.store.Save(f.input.Path, mark); err != nil {
			return err
		}
	}
}

// collect waits for at least one line and returns once the batch is full or
// batchAge old, along with the offset after its last line.
func (f *follower) collect(ctx context.Context, file *input.File, generation string) (batch []envelope.Envelope, end int64, err error) {
	var size int
	var deadline time.Time
	for {
		rec, ok, err := file.Next()
		if err != nil {
			return nil, 0, err
		}
		if ok {
			now := time.Now().UTC()
			if len(batch) == 0 {
				deadline = now.Add(f.batchAge)
			}
			if rec.Truncated {
				truncated.Inc()
			}
			batch = append(batch, envelope.Envelope{
				EventID:     envelope.FileEventID(f.agentID, f.input.Path, generation, rec.Offset, rec.Raw),
				SourceType:  f.input.SourceType,
				SourceID:    f.input.Path,
				HostName:    f.hostName,
				Timezone:    f.input.Timezone,
				CollectedAt: now,
				Truncated:   rec.Truncated,
				Raw:         rec.Raw,
			})
			size += len(rec.Raw)
			end = rec.End
		}
		if len(batch) == maxBatch || size >= maxBatchBytes || len(batch) > 0 && !time.Now().Before(deadline) {
			return batch, end, nil
		}
		if !ok {
			select {
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			case <-time.After(pollInterval):
			}
		}
	}
}
