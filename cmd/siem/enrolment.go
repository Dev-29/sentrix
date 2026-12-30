package main

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"sentrix/internal/agentpackage"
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
	return cmd.change(ctx, "agent.token", "", ttl.String(), func(db *sql.DB) error {
		token, expires, err := postgres.NewAgents(db).CreateToken(ctx, *ttl)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "Token:          %s\nCA fingerprint: %s\n", token, pki.Fingerprint(ca))
		_, _ = fmt.Fprintf(c.stderr, "The token enrols one agent, until %s.\n", expires.UTC().Format(time.RFC3339))
		return nil
	})
}

// agentPackage writes the file that installs the agent on another computer.
func (c cli) agentPackage(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin agent package")
	address := cmd.flags.String("address", "", "name or address by which the computer reaches this server (default: the first one in the server's certificate)")
	output := cmd.flags.String("output", "", "the file to write (default: its usual name, in this directory)")
	system, ok := cmd.parseOne(args, "the system: linux or windows")
	if !ok {
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsPostgres, config.NeedsCA, []string{"gateway.cert_file"})
	if err != nil {
		return cmd.fail(err)
	}
	ca, err := pki.ReadCertificate(cfg.Gateway.ClientCAFile)
	if err != nil {
		return cmd.fail(err)
	}
	packages := agentPackages(cfg.Gateway, pki.Fingerprint(ca))
	p, err := packages.Build(system, *address)
	if err != nil {
		return cmd.fail(err)
	}
	return cmd.change(ctx, "agent.package", p.Name, "sha256:"+p.SHA256, func(*sql.DB) error {
		path := cmp.Or(*output, p.Name)
		if err := os.WriteFile(path, p.Data, 0o644); err != nil { //nolint:gosec // it has no secret, and others may copy it
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "Package: %s\nSHA-256: %s\n", path, p.SHA256)
		_, _ = fmt.Fprintln(c.stderr, "It fits every computer with this system. Each one needs a token of its own: siem admin token create")
		if packages.OnlyHere() {
			_, _ = fmt.Fprintln(c.stderr, "It works only on this computer, because the gateway doesn't listen for others: see gateway.addr.")
		}
		return nil
	})
}

// agentPackages looks for the agent's programs where install-server.sh puts them, and
// next to this program.
func agentPackages(cfg config.Gateway, fingerprint string) *agentpackage.Packages {
	var dirs []string
	if program, err := os.Executable(); err == nil {
		dir := filepath.Dir(program)
		dirs = []string{filepath.Join(dir, "..", "lib", "siem", "agents"), dir}
	}
	return agentpackage.New(cfg, fingerprint, dirs...)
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
	return cmd.change(ctx, "agent.revoke", id, "", func(db *sql.DB) error {
		since, err := postgres.NewAgents(db).Revoke(ctx, id)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "agent %s is revoked since %s; the gateway blocks it within 30 seconds\n", id, since.UTC().Format(time.RFC3339))
		return nil
	})
}
