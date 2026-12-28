// Command siem-agent collects logs on an endpoint and ships them to the SIEM.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // the config names timezones, and not every host has zone files

	"sentrix/internal/agent"
	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
	"sentrix/internal/logging"
)

const usage = `Usage: siem-agent <command> [flags]

Commands:
  run            Collect logs and send them to the server
  check-config   Validate the file given with --config
  version        Print the version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 for success, 1 for failure, 2 for wrong usage.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		_, _ = fmt.Fprintln(stdout, buildinfo.String("siem-agent"))
		return 0
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	case "run", "check-config":
	default:
		_, _ = fmt.Fprintf(stderr, "siem-agent: unknown command %q\n\n%s", args[0], usage)
		return 2
	}

	flags := flag.NewFlagSet("siem-agent "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the JSON config file")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if *path == "" || flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "usage: siem-agent %s --config <file>\n", args[0])
		return 2
	}
	cfg, err := config.LoadAgent(*path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "siem-agent: %v\n", err)
		return 1
	}
	if args[0] == "check-config" {
		_, _ = fmt.Fprintln(stdout, "config OK")
		return 0
	}
	log, err := logging.New(stderr, cfg.LogLevel)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "siem-agent: %v\n", err)
		return 1
	}
	if err := agent.Run(ctx, cfg, log); err != nil {
		log.Error("agent failed", "error", err)
		return 1
	}
	return 0
}
