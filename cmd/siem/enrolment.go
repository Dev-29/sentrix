package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/pki"
	"sentrix/internal/store/postgres"
)

// maxTokenTTL keeps forgotten tokens from being useful to whoever finds them.
const maxTokenTTL = 24 * time.Hour

// createToken prints what a new agent needs to enrol.
func (c cli) createToken(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin token create")
	ttl := cmd.flags.Duration("ttl", 15*time.Minute, "how long the token is valid, at most 24h")
	if !cmd.parse(args) {
		return 2
	}
	if *ttl < time.Second || *ttl > maxTokenTTL {
		cmd.fail(errors.New("--ttl must be from 1s to 24h"))
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsPostgres, config.NeedsCA)
	if err != nil {
		return cmd.fail(err)
	}
	ca, err := pki.ReadCertificate(cfg.Gateway.ClientCAFile)
	if err != nil {
		return cmd.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	token, expires, err := postgres.NewAgents(db).CreateToken(ctx, *ttl)
	if err != nil {
		return cmd.fail(err)
	}
	_, _ = fmt.Fprintf(c.stdout, "Token:          %s\nCA fingerprint: %s\n", token, pki.Fingerprint(ca))
	_, _ = fmt.Fprintf(c.stderr, "The token enrols one agent, until %s.\n", expires.UTC().Format(time.RFC3339))
	return 0
}

// revokeAgent blocks an agent for good.
func (c cli) revokeAgent(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin agent revoke")
	if err := cmd.flags.Parse(args); err != nil {
		return 2
	}
	id := cmd.flags.Arg(0)
	if cmd.flags.NArg() != 1 || !pki.ValidAgentID(id) {
		cmd.fail(errors.New("give one agent ID: siem admin agent revoke <id>"))
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsPostgres)
	if err != nil {
		return cmd.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	since, err := postgres.NewAgents(db).Revoke(ctx, id)
	if err != nil {
		return cmd.fail(err)
	}
	_, _ = fmt.Fprintf(c.stdout, "agent %s is revoked since %s; the gateway blocks it within 30 seconds\n", id, since.UTC().Format(time.RFC3339))
	return 0
}
