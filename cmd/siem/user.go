package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"sentrix/internal/auth"
	"sentrix/internal/config"
	"sentrix/internal/store/postgres"
)

// osUser returns the name of whoever runs the command, or an empty text.
func osUser() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return behindSudo(u, os.Getenv("SUDO_USER"))
}

// behindSudo returns the user who ran sudo, because "root" would say nothing. Only
// root is believed: others could claim to be anyone.
func behindSudo(u *user.User, sudoUser string) string {
	if u.Uid == "0" && sudoUser != "" {
		return sudoUser
	}
	return u.Username
}

// change does something that the audit log records first. It returns the exit code.
func (c command) change(ctx context.Context, action, target, detail string, do func(*sql.DB) error) int {
	cfg, _, err := c.load(config.NeedsPostgres)
	if err != nil {
		return c.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return c.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	audit := postgres.NewAudit(db)
	id, err := audit.Start(ctx, postgres.AuditEntry{Actor: "cli:" + osUser(), Action: action, Target: target, Detail: detail})
	if err != nil {
		return c.fail(err)
	}
	err = do(db)
	result := postgres.AuditDone
	if err != nil {
		result = "failed: " + err.Error()
	}
	// Also after Ctrl-C.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := errors.Join(err, audit.Finish(finish, id, result)); err != nil {
		return c.fail(err)
	}
	return 0
}

// parseUser reads the flags and the name of a user.
func (c command) parseUser(args []string) (string, bool) {
	name, ok := c.parseOne(args, "the name of a user")
	return strings.ToLower(name), ok
}

const roleUsage = "viewer (reads), analyst (also handles alerts) or admin (also manages rules, agents and users) (required)"

func (c cli) createUser(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin user create")
	role := cmd.flags.String("role", "", roleUsage)
	name, ok := cmd.parseUser(args)
	if !ok {
		return 2
	}
	if *role == "" {
		cmd.fail(errors.New("--role is required"))
		return 2
	}
	return cmd.change(ctx, "user.create", name, *role, func(db *sql.DB) error {
		password := auth.NewPassword()
		if err := postgres.NewUsers(db).Create(ctx, name, postgres.Role(*role), auth.HashPassword(password)); err != nil {
			return err
		}
		c.printPassword(password)
		return nil
	})
}

func (c cli) resetUser(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin user reset")
	name, ok := cmd.parseUser(args)
	if !ok {
		return 2
	}
	return cmd.change(ctx, "user.reset", name, "", func(db *sql.DB) error {
		password := auth.NewPassword()
		if err := postgres.NewUsers(db).Reset(ctx, name, auth.HashPassword(password)); err != nil {
			return err
		}
		c.printPassword(password)
		return nil
	})
}

func (c cli) printPassword(password string) {
	_, _ = fmt.Fprintf(c.stdout, "Password: %s\n", password)
	_, _ = fmt.Fprintln(c.stderr, "It isn't stored and won't be shown again. It has to be changed at the first login.")
}

func (c cli) setRole(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin user role")
	role := cmd.flags.String("role", "", roleUsage)
	name, ok := cmd.parseUser(args)
	if !ok {
		return 2
	}
	if *role == "" {
		cmd.fail(errors.New("--role is required"))
		return 2
	}
	return cmd.change(ctx, "user.role", name, *role, func(db *sql.DB) error {
		return postgres.NewUsers(db).SetRole(ctx, name, postgres.Role(*role))
	})
}

func (c cli) disableUser(ctx context.Context, args []string, disabled bool) int {
	action := "enable"
	if disabled {
		action = "disable"
	}
	cmd := c.newCommand("admin user " + action)
	name, ok := cmd.parseUser(args)
	if !ok {
		return 2
	}
	return cmd.change(ctx, "user."+action, name, "", func(db *sql.DB) error {
		return postgres.NewUsers(db).SetDisabled(ctx, name, disabled)
	})
}

func (c cli) listUsers(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin user list")
	if !cmd.parse(args) {
		return 2
	}
	return cmd.withDB(func(db *sql.DB) error {
		users, err := postgres.NewUsers(db).All(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			state := "active"
			switch {
			case !u.DisabledAt.IsZero():
				state = "disabled"
			case !u.Ready():
				state = "new" // or reset: something is left to do at the next login
			}
			line := fmt.Sprintf("%s role=%s state=%s codes=%t", u.Name, u.Role, state, u.HasTOTP)
			if !u.LastSeenAt.IsZero() {
				line += " last_seen=" + formatTime(u.LastSeenAt)
			}
			_, _ = fmt.Fprintln(c.stdout, line)
		}
		_, _ = fmt.Fprintf(c.stderr, "%d users\n", len(users))
		return nil
	})
}
