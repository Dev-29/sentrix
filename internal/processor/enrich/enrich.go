// Package enrich adds GeoIP, asset and threat data to events.
//
// Enrichment never delays or loses an event. Every lookup works on data in
// memory, and each enricher loads its data in the background. If one of them
// fails, it goes on with the data it has, or its fields stay empty.
package enrich

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/store/postgres"
)

const (
	refreshInterval = 30 * time.Second // the README promises new data within a minute
	loadTimeout     = 20 * time.Second
	startTimeout    = 10 * time.Second
)

var failures = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "enrichment_failures_total",
	Help: "Failed attempts to load an enricher's data (load), and events stored without it because of a failure (lookup).",
}, []string{"enricher", "step"})

// A lookup adds data to one event. It only reads memory, so it can't hang.
type lookup func(*schema.Event) error

// An enricher adds one kind of data. load returns nil if its data hasn't
// changed since the last successful call.
type enricher struct {
	name     string
	load     func(context.Context) (lookup, error)
	current  atomic.Pointer[lookup]
	reported atomic.Bool // whether a failed lookup was logged since the last load
}

// Set is all enrichers that are configured.
type Set struct {
	enrichers []*enricher
	log       *slog.Logger
	every     time.Duration
}

// New returns the enrichers. A GeoIP file that isn't configured is left out.
func New(cfg config.Enrichment, lists *postgres.Lists, log *slog.Logger) *Set {
	s := &Set{log: log, every: refreshInterval}
	if cfg.GeoIPCountryFile != "" {
		s.add("geoip_country", geoIP(cfg.GeoIPCountryFile, setCountry))
	}
	if cfg.GeoIPASNFile != "" {
		s.add("geoip_asn", geoIP(cfg.GeoIPASNFile, setASN))
	}
	s.add("assets", assets(lists))
	s.add("threats", threats(lists))
	return s
}

func (s *Set) add(name string, load func(context.Context) (lookup, error)) {
	for _, step := range []string{"load", "lookup"} {
		failures.WithLabelValues(name, step) // so that it is exported as 0 from the start
	}
	s.enrichers = append(s.enrichers, &enricher{name: name, load: load})
}

// Start loads the data and keeps it up to date until ctx is done. It returns
// once every enricher has tried, or after 10 seconds. Each one has its own
// goroutine, so that one that hangs doesn't stop the others.
func (s *Set) Start(ctx context.Context) {
	tried := make(chan struct{}, len(s.enrichers))
	for _, e := range s.enrichers {
		go func() {
			healthy := s.refresh(ctx, e, true)
			tried <- struct{}{}
			ticker := time.NewTicker(s.every)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					healthy = s.refresh(ctx, e, healthy)
				}
			}
		}()
	}
	timeout := time.After(startTimeout)
	for range s.enrichers {
		select {
		case <-tried:
		case <-ctx.Done():
			return
		case <-timeout:
			s.log.Warn("some enrichment data is still loading, events are stored without it until then")
			return
		}
	}
}

// refresh loads new data, if there is any, and reports whether that worked. It
// logs only when that changes.
func (s *Set) refresh(ctx context.Context, e *enricher, wasHealthy bool) (healthy bool) {
	loadCtx, cancel := context.WithTimeout(ctx, loadTimeout)
	defer cancel()
	var f lookup
	err := guard(func() (err error) { f, err = e.load(loadCtx); return err })
	if ctx.Err() != nil {
		return wasHealthy
	}
	if err != nil {
		failures.WithLabelValues(e.name, "load").Inc()
		if wasHealthy {
			s.log.Error("can't load enrichment data, will keep trying", "enricher", e.name, "has_older_data", e.current.Load() != nil, "error", err)
		}
		return false
	}
	if f != nil {
		e.current.Store(&f)
		e.reported.Store(false)
		s.log.Info("enrichment data loaded", "enricher", e.name)
	} else if !wasHealthy {
		s.log.Info("enrichment data can be loaded again", "enricher", e.name)
	}
	return true
}

var errNotLoaded = errors.New("no data loaded yet")

// Apply adds everything that is known about the event. A failure costs only the
// fields of the enricher that failed.
func (s *Set) Apply(ev *schema.Event) {
	for _, e := range s.enrichers {
		err := errNotLoaded
		if f := e.current.Load(); f != nil {
			err = guard(func() error { return (*f)(ev) })
		}
		if err == nil {
			continue
		}
		failures.WithLabelValues(e.name, "lookup").Inc()
		if err != errNotLoaded && e.reported.CompareAndSwap(false, true) { //nolint:errorlint // never wrapped
			s.log.Error("enrichment failed, further failures are only counted", "enricher", e.name, "error", err)
		}
	}
}

// panicError hides the panic value, which could quote the event.
type panicError struct{ stack []byte }

func (e panicError) Error() string { return "crashed: " + string(e.stack) }

func guard(f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = panicError{debug.Stack()}
		}
	}()
	return f()
}
