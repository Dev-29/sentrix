// Command siem is the SIEM server and its administration tool.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
	"sentrix/internal/logging"
	"sentrix/internal/store"
)

const usage = `Usage: siem <command> [flags]

Commands:
  migrate   Apply pending database migrations
  version   Print the version

Configuration comes from --config (JSON) and SIEM_* environment variables.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 for success, 1 for failure, 2 for wrong usage.
func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		_, _ = fmt.Fprintln(stdout, buildinfo.String("siem"))
		return 0
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	case "migrate":
		return migrate(ctx, args[1:], lookupEnv, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "siem: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func migrate(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stderr io.Writer) int {
	flags := flag.NewFlagSet("siem migrate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to a JSON config file")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}
	cfg, err := config.LoadServer(*path, lookupEnv)
	if err == nil {
		err = cfg.Require(config.NeedsPostgres, config.NeedsClickHouse)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "siem migrate: %v\n", err)
		return 1
	}
	log, err := logging.New(stderr, cfg.LogLevel)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "siem migrate: %v\n", err)
		return 1
	}
	applied, err := store.Migrate(ctx, cfg, log)
	if err != nil {
		log.Error("migration failed", "applied", applied, "error", err)
		return 1
	}
	log.Info("migrations complete", "applied", applied)
	return 0
}
