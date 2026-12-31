package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/alert/health"
	"sentrix/internal/alert/notify"
	"sentrix/internal/api"
	"sentrix/internal/config"
	"sentrix/internal/detect"
	"sentrix/internal/gateway"
	"sentrix/internal/httpserver"
	"sentrix/internal/locate"
	"sentrix/internal/metrics"
	"sentrix/internal/pki"
	"sentrix/internal/processor"
	"sentrix/internal/processor/enrich"
	"sentrix/internal/queue"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/syslog"
	"sentrix/web"
)

const (
	roleGateway   = "gateway"
	roleSyslog    = "syslog"
	roleProcessor = "processor"
	roleDetector  = "detector"
	roleAPI       = "api"
)

// serve runs the chosen roles in this process until ctx is done or one fails.
func (c cli) serve(ctx context.Context, args []string) int {
	cmd := c.newCommand("serve")
	roleList := cmd.flags.String("roles", "gateway,syslog,processor,detector,api", "comma-separated roles to run")
	backfill := cmd.flags.Bool("backfill", false, "accept event times up to 29 days old, to load historical logs")
	if !cmd.parse(args) {
		return 2
	}
	roles, err := parseRoles(*roleList)
	if err != nil {
		cmd.fail(err)
		return 2
	}
	runsGateway, runsProcessor := slices.Contains(roles, roleGateway), slices.Contains(roles, roleProcessor)
	runsDetector, runsAPI := slices.Contains(roles, roleDetector), slices.Contains(roles, roleAPI)
	needs := [][]string{config.NeedsPostgres, config.NeedsNATS}
	if runsGateway {
		needs = append(needs, config.NeedsGateway)
	}
	if runsProcessor || runsDetector {
		needs = append(needs, config.NeedsClickHouse)
	}
	if runsAPI {
		needs = append(needs, config.NeedsAPI)
	}
	cfg, log, err := cmd.load(needs...)
	if err != nil {
		return cmd.fail(err)
	}
	runsSyslog := slices.Contains(roles, roleSyslog)
	if runsSyslog && len(cfg.Syslog.Sources) == 0 {
		if len(roles) == 1 {
			return cmd.fail(errors.New("the role syslog needs syslog.sources in the configuration file"))
		}
		log.Info("syslog.sources is empty, so the server doesn't receive syslog")
		runsSyslog = false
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
	fail := func(err error) int { return cmd.fail(startError(ctx, err)) }
	group.Go(func() error { return metrics.Serve(ctx, cfg.MetricsAddr) })
	if runsGateway {
		ca, err := pki.LoadCA(cfg.Gateway.ClientCAFile, cfg.Gateway.ClientCAKeyFile)
		if err != nil {
			return fail(err)
		}
		ingestTLS, err := pki.IngestTLS(cfg.Gateway.CertFile, cfg.Gateway.KeyFile, ca)
		if err != nil {
			return fail(err)
		}
		enrolmentTLS, err := pki.EnrolmentTLS(cfg.Gateway.CertFile, cfg.Gateway.KeyFile, ca)
		if err != nil {
			return fail(err)
		}
		gw := gateway.New(q, postgres.NewAgents(db), ca, log)
		if err := gw.LoadRevocations(ctx); err != nil {
			return fail(err)
		}
		group.Go(func() error { gw.WatchRevocations(ctx); return nil })
		group.Go(func() error { return httpserver.Run(ctx, gw.IngestServer(cfg.Gateway.Addr, ingestTLS)) })
		group.Go(func() error {
			return httpserver.Run(ctx, gw.EnrolmentServer(cfg.Gateway.EnrolmentAddr, enrolmentTLS))
		})
		for _, addr := range []string{cfg.Gateway.Addr, cfg.Gateway.EnrolmentAddr} {
			server, err := locate.Listen(ctx, addr, pki.Fingerprint(ca.Certificate), log)
			switch {
			case errors.Is(err, locate.ErrOneAddress): // the operator wants exactly this one
			case err != nil:
				log.Warn("agents can't find this server by themselves if its address changes", "addr", addr, "error", err)
			default:
				group.Go(func() error { server.Run(ctx); return nil })
			}
		}
	}
	if runsSyslog {
		receiver, err := syslog.Listen(ctx, cfg.Syslog, q.Publish, log)
		if err != nil {
			return fail(err)
		}
		log.Info("receiving syslog", "addrs", receiver.Addrs(), "sources", len(cfg.Syslog.Sources))
		group.Go(func() error { return receiver.Run(ctx) })
	}
	var events *clickhouse.Events
	if runsProcessor || runsDetector {
		if events, err = clickhouse.OpenEvents(cfg.ClickHouse); err != nil {
			return fail(err)
		}
		defer events.Close() //nolint:errcheck // nothing to flush
	}
	if runsProcessor {
		data := enrich.New(cfg.Enrichment, postgres.NewLists(db), log)
		p := processor.New(q, events, data.Apply, log, *backfill)
		group.Go(func() error {
			data.Start(ctx)
			p.Run(ctx)
			return nil
		})
	}
	if runsDetector {
		sender, err := notify.New(cfg.Notify, log)
		if err != nil {
			return fail(err)
		}
		alerts := postgres.NewDetections(db, sender.Channels()...)
		if len(sender.Channels()) == 0 {
			log.Info("no notification channel is configured; alerts are only stored")
		}
		d := detect.New(events, alerts, log)
		h := health.New(health.Options{
			Alerts: alerts, Agents: postgres.NewAgents(db), Events: events, Archive: postgres.NewArchive(db), Pending: q.Pending, Log: log,
			Certificates: []string{cfg.Gateway.ClientCAFile, cfg.Gateway.CertFile, cfg.API.CertFile, cfg.Syslog.CertFile},
		})
		group.Go(func() error { d.Run(ctx); return nil })
		group.Go(func() error { h.Run(ctx); return nil })
		group.Go(func() error { sender.Run(ctx, alerts); return nil })
		if cfg.Archive.URL == "" {
			log.Info("archive.url isn't set, so events are deleted after 30 days without a copy")
		} else {
			if strings.HasPrefix(cfg.Archive.URL, "http://") {
				log.Warn("archive.url isn't encrypted: whoever can listen on the way to the storage can read all events")
			}
			a := newArchiver(cfg, events, db, log)
			group.Go(func() error { a.Run(ctx); return nil })
		}
	}
	if runsAPI {
		server, closeAPI, err := newAPI(cfg, db, q, log)
		if err != nil {
			return fail(err)
		}
		defer closeAPI()
		group.Go(func() error { return httpserver.Run(ctx, server) })
	}
	log.Info("server started", "roles", roles, "gateway_addr", cfg.Gateway.Addr, "enrolment_addr", cfg.Gateway.EnrolmentAddr,
		"api_addr", cfg.API.Addr, "metrics_addr", cfg.MetricsAddr)
	if err := group.Wait(); err != nil {
		log.Error("server failed", "error", err)
		return 1
	}
	log.Info("server stopped")
	return 0
}

// newAPI returns the server for browsers. It reads events as a user that can do
// nothing else.
func newAPI(cfg config.Server, db *sql.DB, q *queue.Queue, log *slog.Logger) (server *http.Server, closeEvents func(), err error) {
	cert, err := tls.LoadX509KeyPair(cfg.API.CertFile, cfg.API.KeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read the certificate for browsers: %w", err)
	}
	ca, err := pki.ReadCertificate(cfg.Gateway.ClientCAFile)
	if err != nil {
		return nil, nil, err
	}
	events, err := clickhouse.OpenReader(cfg.ClickHouse)
	if err != nil {
		return nil, nil, err
	}
	return api.NewServer(cfg.API.Addr, cert, api.Options{
		Users: postgres.NewUsers(db), Audit: postgres.NewAudit(db), Alerts: postgres.NewDetections(db), Agents: postgres.NewAgents(db),
		Events: events, Packages: agentPackages(cfg.Gateway, pki.Fingerprint(ca)), Pending: q.Pending, Fingerprint: pki.Fingerprint(ca),
		Interface: web.Files(), Log: log,
	}), func() { _ = events.Close() }, nil
}

// startError returns why the server can't start. If one part fails, ctx ends and the parts
// that are still starting fail too, but only the first error tells what is wrong.
func startError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) {
		return cmp.Or(context.Cause(ctx), err)
	}
	return err
}

func parseRoles(list string) ([]string, error) {
	var roles []string
	for r := range strings.SplitSeq(list, ",") {
		switch r {
		case roleGateway, roleSyslog, roleProcessor, roleDetector, roleAPI:
			roles = append(roles, r)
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
