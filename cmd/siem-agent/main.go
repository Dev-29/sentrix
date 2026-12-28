// Command siem-agent collects logs on an endpoint and ships them to the SIEM.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
)

const usage = `Usage: siem-agent <command> [flags]

Commands:
  check-config   Validate the file given with --config
  version        Print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns the exit code: 0 for success, 1 for failure, 2 for wrong usage.
func run(args []string, stdout, stderr io.Writer) int {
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
	case "check-config":
		return checkConfig(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "siem-agent: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func checkConfig(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("siem-agent check-config", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the JSON config file")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *path == "" || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "usage: siem-agent check-config --config <file>")
		return 2
	}
	if _, err := config.LoadAgent(*path); err != nil {
		_, _ = fmt.Fprintf(stderr, "siem-agent: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "config OK")
	return 0
}
