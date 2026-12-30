// Command siem is the SIEM server and its administration tool.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // log timezones must resolve on hosts without zone files

	"sentrix/internal/buildinfo"
	"sentrix/internal/config"
	"sentrix/internal/logging"
	"sentrix/internal/store"
)

const usage = `Usage: siem <command> [flags]

Commands:
  serve                     Run the server
  migrate                   Apply pending database migrations
  admin search              Find events
  admin token create        Create a single-use token that enrols an agent
  admin agent package <system>  Make the file that installs the agent on Linux or Windows
  admin agent revoke <id>   Block an agent for good
  admin assets import       Replace the list of rated hosts from a CSV file
  admin threats import      Replace the indicators of a threat feed from a CSV file
  admin rule import         Add or update detection rules from YAML files
  admin rule list           List the rules and their last runs
  admin rule enable <id>    Turn a rule on
  admin rule disable <id>   Turn a rule off
  admin rule test <file>    Try a rule on sample events
  admin alert list          List the newest alerts
  admin alert show <n>      Print an alert with its events, notes and notifications
  admin alert investigate <n>  Start to work on a new alert
  admin alert close <n>     Close an alert with a reason
  admin alert note <n>      Add a note to an alert
  admin suppression add     Hold back alerts of a rule about events that fit a condition
  admin suppression list    List the suppressions and how many alerts they held back
  admin suppression end <n> End a suppression now
  admin user create <name>  Add someone who can log in, and print the first password
  admin user list           List the users
  admin user role <name>    Change what a user may do
  admin user reset <name>   Print a new password and remove the one-time codes
  admin user disable <name>  End all sessions and refuse new ones
  admin user enable <name>  Allow a disabled user to log in again
  admin archive run         Copy finished days to the archive now
  admin archive list        List the archived days of the last month
  version                   Print the version

Configuration comes from --config or SIEM_CONFIG (a JSON file) and SIEM_* environment variables.
Run a command with -h to see its flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	c := cli{lookupEnv: os.LookupEnv, stdout: os.Stdout, stderr: os.Stderr}
	code := c.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// cli holds what the commands take from the process, so tests can replace it.
type cli struct {
	lookupEnv      func(string) (string, bool)
	stdout, stderr io.Writer
}

// run returns the exit code: 0 for success, 1 for failure, 2 for wrong usage.
func (c cli) run(ctx context.Context, args []string) int {
	command := ""
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	if command == "admin" && len(args) > 0 {
		command, args = "admin "+args[0], args[1:]
		if command != "admin search" && len(args) > 0 {
			command, args = command+" "+args[0], args[1:]
		}
	}
	switch command {
	case "serve":
		return c.serve(ctx, args)
	case "migrate":
		return c.migrate(ctx, args)
	case "admin search":
		return c.search(ctx, args)
	case "admin token create":
		return c.createToken(ctx, args)
	case "admin agent package":
		return c.agentPackage(ctx, args)
	case "admin agent revoke":
		return c.revokeAgent(ctx, args)
	case "admin assets import":
		return c.importAssets(ctx, args)
	case "admin threats import":
		return c.importThreats(ctx, args)
	case "admin rule import":
		return c.importRules(ctx, args)
	case "admin rule list":
		return c.listRules(ctx, args)
	case "admin rule enable":
		return c.setRule(ctx, args, true)
	case "admin rule disable":
		return c.setRule(ctx, args, false)
	case "admin rule test":
		return c.testRule(ctx, args)
	case "admin alert list":
		return c.listAlerts(ctx, args)
	case "admin alert show":
		return c.showAlert(ctx, args)
	case "admin alert investigate":
		return c.investigateAlert(ctx, args)
	case "admin alert close":
		return c.closeAlert(ctx, args)
	case "admin alert note":
		return c.noteAlert(ctx, args)
	case "admin suppression add":
		return c.addSuppression(ctx, args)
	case "admin suppression list":
		return c.listSuppressions(ctx, args)
	case "admin suppression end":
		return c.endSuppression(ctx, args)
	case "admin user create":
		return c.createUser(ctx, args)
	case "admin user list":
		return c.listUsers(ctx, args)
	case "admin user role":
		return c.setRole(ctx, args)
	case "admin user reset":
		return c.resetUser(ctx, args)
	case "admin user disable":
		return c.disableUser(ctx, args, true)
	case "admin user enable":
		return c.disableUser(ctx, args, false)
	case "admin archive run":
		return c.runArchive(ctx, args)
	case "admin archive list":
		return c.listArchive(ctx, args)
	case "version":
		_, _ = fmt.Fprintln(c.stdout, buildinfo.String("siem"))
		return 0
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(c.stdout, usage)
		return 0
	case "", "admin":
		_, _ = fmt.Fprint(c.stderr, usage)
		return 2
	default:
		_, _ = fmt.Fprintf(c.stderr, "siem: unknown command %q\n\n%s", command, usage)
		return 2
	}
}

// command is the part that every command shares: flags, config and logger.
type command struct {
	flags  *flag.FlagSet
	config *string
	cli    cli
}

func (c cli) newCommand(name string) command {
	flags := flag.NewFlagSet("siem "+name, flag.ContinueOnError)
	flags.SetOutput(c.stderr)
	path, _ := c.lookupEnv("SIEM_CONFIG")
	return command{flags: flags, config: flags.String("config", path, "path to a JSON config file"), cli: c}
}

// parse returns false if the arguments are wrong. The message is already printed.
func (c command) parse(args []string) bool {
	if err := c.flags.Parse(args); err != nil {
		return false
	}
	if c.flags.NArg() > 0 {
		_, _ = fmt.Fprintf(c.cli.stderr, "%s: unexpected argument %q\n", c.flags.Name(), c.flags.Arg(0))
		return false
	}
	return true
}

func (c command) load(needs ...[]string) (config.Server, *slog.Logger, error) {
	cfg, err := config.LoadServer(*c.config, c.cli.lookupEnv)
	if err == nil {
		err = cfg.Require(needs...)
	}
	if err != nil {
		return config.Server{}, nil, err
	}
	log, err := logging.New(c.cli.stderr, cfg.LogLevel)
	return cfg, log, err
}

// fail prints the error, which can quote a file that someone else wrote.
func (c command) fail(err error) int {
	_, _ = fmt.Fprintf(c.cli.stderr, "%s: %s\n", c.flags.Name(), escape(err.Error(), "\n"))
	return 1
}

func (c cli) migrate(ctx context.Context, args []string) int {
	cmd := c.newCommand("migrate")
	if !cmd.parse(args) {
		return 2
	}
	cfg, log, err := cmd.load(config.NeedsPostgres, config.NeedsClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	applied, err := store.Migrate(ctx, cfg, log)
	if err != nil {
		log.Error("migration failed", "applied", applied, "error", err)
		return 1
	}
	log.Info("migrations complete", "applied", applied)
	return 0
}
