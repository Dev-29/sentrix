package main

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/config"
	"sentrix/internal/gateway"
	"sentrix/internal/httpserver"
	"sentrix/internal/metrics"
	"sentrix/internal/pki"
	"sentrix/internal/processor"
	"sentrix/internal/processor/enrich"
	"sentrix/internal/queue"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	roleGateway   = "gateway"
	roleProcessor = "processor"
)

// serve runs the chosen roles in this process until ctx is done or one fails.
func (c cli) serve(ctx context.Context, args []string) int {
	cmd := c.newCommand("serve")
	roleList := cmd.flags.String("roles", "gateway,processor", "comma-separated roles to run")
	backfill := cmd.flags.Bool("backfill", false, "accept event times up to 29 days old, to load historical logs")
	if !cmd.parse(args) {
		return 2
	}
	roles, err := parseRoles(*roleList)
	if err != nil {
		cmd.fail(err)
		return 2
	}
	needs := [][]string{config.NeedsNATS, config.NeedsPostgres}
	if slices.Contains(roles, roleGateway) {
		needs = append(needs, config.NeedsGateway)
	}
	if slices.Contains(roles, roleProcessor) {
		needs = append(needs, config.NeedsClickHouse)
	}
	cfg, log, err := cmd.load(needs...)
	if err != nil {
		return cmd.fail(err)
	}

	nc, err := queue.Connect(cfg.NATS, log)
	if err != nil {
		return cmd.fail(err)
	}
	defer nc.Close()
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	q, err := queue.Open(openCtx, nc, queue.Options{})
	if err != nil {
		return cmd.fail(err)
	}
	registerPending(q)
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush

	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return metrics.Serve(ctx, cfg.MetricsAddr) })
	if slices.Contains(roles, roleGateway) {
		ca, err := pki.LoadCA(cfg.Gateway.ClientCAFile, cfg.Gateway.ClientCAKeyFile)
		if err != nil {
			return cmd.fail(err)
		}
		ingestTLS, err := pki.IngestTLS(cfg.Gateway.CertFile, cfg.Gateway.KeyFile, ca)
		if err != nil {
			return cmd.fail(err)
		}
		enrolmentTLS, err := pki.EnrolmentTLS(cfg.Gateway.CertFile, cfg.Gateway.KeyFile, ca)
		if err != nil {
			return cmd.fail(err)
		}
		gw := gateway.New(q, postgres.NewAgents(db), ca, log)
		if err := gw.LoadRevocations(ctx); err != nil {
			return cmd.fail(err)
		}
		group.Go(func() error { gw.WatchRevocations(ctx); return nil })
		group.Go(func() error { return httpserver.Run(ctx, gw.IngestServer(cfg.Gateway.Addr, ingestTLS)) })
		group.Go(func() error {
			return httpserver.Run(ctx, gw.EnrolmentServer(cfg.Gateway.EnrolmentAddr, enrolmentTLS))
		})
	}
	if slices.Contains(roles, roleProcessor) {
		events, err := clickhouse.OpenEvents(cfg.ClickHouse)
		if err != nil {
			return cmd.fail(err)
		}
		defer events.Close() //nolint:errcheck // nothing to flush
		data := enrich.New(cfg.Enrichment, postgres.NewLists(db), log)
		p := processor.New(q, events, data.Apply, log, *backfill)
		group.Go(func() error {
			data.Start(ctx)
			p.Run(ctx)
			return nil
		})
	}
	log.Info("server started", "roles", roles, "gateway_addr", cfg.Gateway.Addr, "enrolment_addr", cfg.Gateway.EnrolmentAddr, "metrics_addr", cfg.MetricsAddr)
	if err := group.Wait(); err != nil {
		log.Error("server failed", "error", err)
		return 1
	}
	log.Info("server stopped")
	return 0
}

func parseRoles(list string) ([]string, error) {
	var roles []string
	for r := range strings.SplitSeq(list, ",") {
		switch r {
		case roleGateway, roleProcessor:
			roles = append(roles, r)
		case "syslog", "detector", "api":
			return nil, fmt.Errorf("role %q isn't built yet", r)
		default:
			return nil, fmt.Errorf("unknown role %q", r)
		}
	}
	return roles, nil
}

func registerPending(q *queue.Queue) {
	prometheus.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "queue_pending",
		Help: "Events in the queue that aren't in ClickHouse yet.",
	}, func() float64 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		n, err := q.Pending(ctx)
		if err != nil {
			return math.NaN()
		}
		return float64(n)
	}))
}
