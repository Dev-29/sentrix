// Command siem-agent collects logs on an endpoint and ships them to the SIEM.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	_ "time/tzdata" // the config names timezones, and not every host has zone files

	"sentrix/internal/agent"
	"sentrix/internal/agent/enroll"
	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
	"sentrix/internal/logging"
)

const usage = `Usage: siem-agent <command> [flags]

Commands:
  enroll         Get this host's certificate, with a token from siem admin token create
  run            Collect logs and send them to the server
  check-config   Validate the file given with --config
  version        Print the version
`

func main() {
	if code, ok := asService(func(ctx context.Context, messages io.Writer) int {
		return run(ctx, os.Args[1:], strings.NewReader(""), messages, messages)
	}); ok {
		os.Exit(code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 for success, 1 for failure, 2 for wrong usage.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
	case "run", "check-config", "enroll":
	default:
		_, _ = fmt.Fprintf(stderr, "siem-agent: unknown command %q\n\n%s", args[0], usage)
		return 2
	}

	flags := flag.NewFlagSet("siem-agent "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the JSON config file")
	var server, fingerprint string
	if args[0] == "enroll" {
		flags.StringVar(&server, "server", "", "the server's enrolment address, such as https://siem.example:8444")
		flags.StringVar(&fingerprint, "ca-fingerprint", "", "the CA fingerprint printed with the token")
	}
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
	switch args[0] {
	case "check-config":
		_, _ = fmt.Fprintln(stdout, "config OK")
		return 0
	case "enroll":
		id, err := enrol(ctx, cfg.StateDir, server, fingerprint, stdin, stderr)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "siem-agent: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "enrolled as %s\n", id)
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

// enrol gets and saves this host's identity. The token is read from standard
// input: other users can see the arguments of a process. If the server refuses it,
// the next line is tried.
func enrol(ctx context.Context, stateDir, server, fingerprint string, stdin io.Reader, stderr io.Writer) (agentID string, err error) {
	if server == "" || fingerprint == "" {
		return "", errors.New("enroll needs --server and --ca-fingerprint")
	}
	if err := enroll.Prepare(stateDir); err != nil {
		return "", err
	}
	lines := bufio.NewReader(io.LimitReader(stdin, 1<<16))
	failure := errors.New("no token was given on standard input")
	for {
		_, _ = fmt.Fprint(stderr, "Enrolment token: ")
		line, end := lines.ReadString('\n')
		token := strings.TrimSpace(line)
		if token == "" && end != nil {
			return "", failure
		}
		if token == "" {
			continue
		}
		identity, err := enroll.Enroll(ctx, server, fingerprint, token)
		if err == nil {
			return identity.AgentID, identity.Save(stateDir)
		}
		err = fmt.Errorf("enrolment failed: %w", err)
		if !errors.Is(err, enroll.ErrToken) || end != nil {
			return "", err
		}
		failure = err
		_, _ = fmt.Fprintln(stderr, "The server doesn't accept this token. It has expired, was used already or isn't complete. Try again, or create a new one.")
	}
}
