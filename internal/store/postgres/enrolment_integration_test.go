//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func newAgents(t *testing.T) (*postgres.Agents, func(query string) string) {
	t.Helper()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return postgres.NewAgents(db), func(query string) string {
		t.Helper()
		var got string
		if err := db.QueryRowContext(t.Context(), query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
}

func token(t *testing.T, a *postgres.Agents, ttl time.Duration) string {
	t.Helper()
	token, expires, err := a.CreateToken(t.Context(), ttl)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(expires); (left - ttl).Abs() > time.Minute {
		t.Errorf("token expires in %s, want %s", left, ttl)
	}
	return token
}

func TestTokenWorksOnce(t *testing.T) {
	agents, query := newAgents(t)
	good := token(t, agents, time.Minute)
	if err := agents.Enrol(t.Context(), good, "first"); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		token string
		want  error
	}{
		"used":    {good, postgres.ErrTokenUsed},
		"expired": {token(t, agents, -time.Second), postgres.ErrTokenExpired},
		"unknown": {"nonsense", postgres.ErrTokenUnknown},
		"empty":   {"", postgres.ErrTokenUnknown},
		"SQL":     {"' OR true --", postgres.ErrTokenUnknown},
	} {
		if err := agents.Enrol(t.Context(), tc.token, "second"); !errors.Is(err, tc.want) {
			t.Errorf("%s token: %v, want %v", name, err, tc.want)
		}
	}
	if got := query(`SELECT string_agg(agent_id, ',') FROM agents`); got != "first" {
		t.Errorf("registered agents: %s", got)
	}
	if got := query(`SELECT string_agg(encode(token_hash, 'escape'), ',') FROM enrolment_tokens`); strings.Contains(got, good) {
		t.Error("the token itself is stored")
	}
}

func TestSimultaneousUsesOfATokenEnrolOneAgent(t *testing.T) {
	agents, query := newAgents(t)
	for round := range 5 {
		shared := token(t, agents, time.Minute)
		const uses = 8
		start, results := make(chan struct{}), make(chan error, uses)
		for i := range uses {
			go func() {
				<-start
				results <- agents.Enrol(t.Context(), shared, fmt.Sprintf("agent-%d-%d", round, i))
			}()
		}
		close(start)
		enrolled := 0
		for range uses {
			switch err := <-results; {
			case err == nil:
				enrolled++
			case !errors.Is(err, postgres.ErrTokenUsed):
				t.Errorf("refused with %v, want %v", err, postgres.ErrTokenUsed)
			}
		}
		if enrolled != 1 {
			t.Errorf("round %d: %d agents enrolled with one token", round, enrolled)
		}
	}
	if got := query(`SELECT count(*) FROM agents`); got != "5" {
		t.Errorf("%s agents are registered, want 5", got)
	}
}

// A failure after the token was checked must not use it up.
func TestFailedEnrolmentKeepsTheToken(t *testing.T) {
	agents, _ := newAgents(t)
	if err := agents.Enrol(t.Context(), token(t, agents, time.Minute), "taken"); err != nil {
		t.Fatal(err)
	}
	second := token(t, agents, time.Minute)
	if err := agents.Enrol(t.Context(), second, "taken"); err == nil {
		t.Fatal("two agents have the same ID")
	}
	if err := agents.Enrol(t.Context(), second, "free"); err != nil {
		t.Errorf("the token was used up: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	agents, _ := newAgents(t)
	for _, id := range []string{"good", "bad"} {
		if err := agents.Enrol(t.Context(), token(t, agents, time.Minute), id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := agents.Revoke(t.Context(), "nobody"); !errors.Is(err, postgres.ErrNoAgent) {
		t.Errorf("unknown agent: %v", err)
	}
	since, err := agents.Revoke(t.Context(), "bad")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := agents.Revoke(t.Context(), "bad"); err != nil || !again.Equal(since) {
		t.Errorf("revoked again: %s, %v; want the first time %s", again, err, since)
	}
	// A heartbeat that is still on its way must not bring the agent back.
	if err := agents.RecordHeartbeat(t.Context(), "bad", envelope.Heartbeat{Version: "v", HostName: "h"}); err != nil {
		t.Fatal(err)
	}
	revoked, err := agents.Revoked(t.Context())
	if err != nil || len(revoked) != 1 || !revoked["bad"] {
		t.Errorf("revoked agents: %v, %v", revoked, err)
	}
}
