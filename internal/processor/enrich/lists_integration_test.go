//go:build integration

package enrich

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func TestImportedListsReachEvents(t *testing.T) {
	cfg := testenv.Databases(t)
	log := slog.New(slog.DiscardHandler)
	if _, err := store.Migrate(t.Context(), cfg, log); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lists := postgres.NewLists(db)
	importAssets := func(assets ...postgres.Asset) (removed int64) {
		t.Helper()
		removed, err := lists.ReplaceAssets(t.Context(), assets)
		if err != nil {
			t.Fatal(err)
		}
		return removed
	}
	importThreats := func(feed string, networks ...string) (removed int64) {
		t.Helper()
		var all []postgres.Indicator
		for _, n := range networks {
			all = append(all, postgres.Indicator{Network: netip.MustParsePrefix(n), Description: "from " + feed})
		}
		removed, err := lists.ReplaceIndicators(t.Context(), feed, all)
		if err != nil {
			t.Fatal(err)
		}
		return removed
	}

	s := New(config.Enrichment{}, lists, log)
	s.every = 50 * time.Millisecond
	s.Start(t.Context())
	// becomes waits until events from both addresses are enriched like this.
	becomes := func(when, criticality, feed4, feed6 string) {
		t.Helper()
		testenv.Eventually(t, 10*time.Second, when, func() bool {
			v4, v6 := event("203.0.113.9", ""), event("2001:db8::7", "")
			s.Apply(v4)
			s.Apply(v6)
			return v4.AssetCriticality == criticality && v4.Attributes["threat.feed"] == feed4 && v6.Attributes["threat.feed"] == feed6 &&
				v4.ThreatMatch == (feed4 != "") && v6.ThreatMatch == (feed6 != "")
		})
	}

	becomes("nothing is known at first", "", "", "")
	importAssets(postgres.Asset{HostName: "web01", Criticality: "high"}, postgres.Asset{HostName: "db01", Criticality: "critical"})
	importThreats("a", "203.0.113.9/32", "2001:db8::/32")
	importThreats("b", "203.0.113.9/32")
	becomes("the first import is used", "high", "a, b", "a")

	if n := importAssets(postgres.Asset{HostName: "web01", Criticality: "low"}); n != 2 {
		t.Errorf("replaced %d assets, want 2", n)
	}
	if n := importThreats("a", "203.0.113.0/24"); n != 2 {
		t.Errorf("replaced %d indicators, want 2", n)
	}
	becomes("a feed is replaced and the other one stays", "low", "b", "")
	importThreats("b")
	becomes("a feed is emptied", "low", "a", "")

	// An import that fails halfway changes nothing.
	if _, err := lists.ReplaceAssets(t.Context(), []postgres.Asset{{HostName: "x", Criticality: "low"}, {HostName: "y", Criticality: "urgent"}}); err == nil {
		t.Error("an unknown criticality was stored")
	}
	if all, err := lists.Assets(t.Context()); err != nil || len(all) != 1 || all[0].HostName != "web01" {
		t.Errorf("assets after a failed import: %v, %v", all, err)
	}
}
