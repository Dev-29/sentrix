package enrich

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/schema"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func event(source, destination string) *schema.Event {
	return &schema.Event{HostName: "WEB01", Attributes: map[string]string{}, SourceIP: address(source), DestinationIP: address(destination)}
}

func address(s string) *netip.Addr {
	if s == "" {
		return nil
	}
	ip := schema.StoredIP(netip.MustParseAddr(s))
	return &ip
}

func count(name, step string) float64 {
	return testutil.ToFloat64(failures.WithLabelValues(name, step))
}

func TestGeoIP(t *testing.T) {
	dir := t.TempDir()
	countries, asns := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	testenv.WriteCountries(t, countries, map[string]string{"203.0.113.0/24": "AE", "2001:db8::/32": "NO"})
	testenv.WriteASNs(t, asns, map[string]uint32{"203.0.113.0/25": 64500})

	s := &Set{log: slog.New(slog.DiscardHandler), every: time.Hour}
	s.add("test_country", geoIP(countries, setCountry))
	s.add("test_asn", geoIP(asns, setASN))
	s.Start(t.Context())
	for _, tc := range []struct {
		ip, country string
		asn         uint32
	}{
		{"203.0.113.9", "AE", 64500}, {"203.0.113.200", "AE", 0}, {"2001:db8::7", "NO", 0}, {"198.51.100.1", "", 0}, {"", "", 0},
	} {
		ev := event(tc.ip, "203.0.113.9") // the destination has no columns for this
		s.Apply(ev)
		var asn uint32
		if ev.SourceASN != nil {
			asn = *ev.SourceASN
		}
		if ev.SourceGeoCountry != tc.country || asn != tc.asn || (ev.SourceASN != nil) != (tc.asn != 0) {
			t.Errorf("%q: country %q, ASN %d; want %q, %d", tc.ip, ev.SourceGeoCountry, asn, tc.country, tc.asn)
		}
	}
	if n := count("test_country", "load") + count("test_country", "lookup") + count("test_asn", "load") + count("test_asn", "lookup"); n != 0 {
		t.Errorf("%v failures", n)
	}
}

func TestGeoIPFileProblems(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "country.mmdb")
	load := geoIP(path, setCountry)
	fails := func(when, want string) {
		t.Helper()
		if f, err := load(t.Context()); err == nil || f != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", when, err, want)
		}
	}
	country := func(f lookup) string {
		t.Helper()
		ev := event("203.0.113.9", "")
		if err := f(ev); err != nil {
			t.Fatal(err)
		}
		return ev.SourceGeoCountry
	}

	fails("missing", "no such file")
	testenv.WriteCountries(t, path, map[string]string{"203.0.113.0/24": "AE"})
	first, err := load(t.Context())
	if err != nil || country(first) != "AE" {
		t.Fatalf("good file: %v", err)
	}
	if again, err := load(t.Context()); err != nil || again != nil {
		t.Errorf("an unchanged file was loaded again: %v", err)
	}

	// Cut short in place while it is in use, then filled with something else.
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, int64(len(good)/2)); err != nil {
		t.Fatal(err)
	}
	fails("cut short", "")
	if country(first) != "AE" {
		t.Error("the data in memory changed with the file")
	}
	damaged := bytes.Clone(good)
	for i := range 40 {
		damaged[i] = 0xff
	}
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	fails("damaged", "damaged")
	testenv.WriteASNs(t, path, map[string]uint32{"203.0.113.0/24": 64500})
	fails("swapped with the ASN file", "another kind of data (GeoLite2-ASN)")

	testenv.WriteCountries(t, path, map[string]string{"203.0.113.0/24": "NO"})
	if f, err := load(t.Context()); err != nil || f == nil || country(f) != "NO" {
		t.Errorf("a repaired file wasn't loaded: %v", err)
	}
}

func TestThreatNetworks(t *testing.T) {
	var all []postgres.Indicator
	for _, x := range [][3]string{
		{"203.0.113.0/24", "a", "network"}, {"203.0.113.9/32", "a", ""}, {"203.0.113.9/32", "b", "scanner"},
		{"2001:db8::/32", "a", ""}, {"2001:db8::7/128", "b", ""},
	} {
		all = append(all, postgres.Indicator{Network: netip.MustParsePrefix(x[0]), Feed: x[1], Description: x[2]})
	}
	n := newNetworks(all)
	for _, tc := range []struct{ source, destination, field, indicator, feed, description string }{
		{"203.0.113.9", "", "source.ip", "203.0.113.9/32", "a, b", "scanner"},
		{"203.0.113.10", "", "source.ip", "203.0.113.0/24", "a", "network"},
		{"192.0.2.1", "2001:db8::7", "destination.ip", "2001:db8::7/128", "b", ""},
		{"2001:db8::8", "203.0.113.9", "source.ip", "2001:db8::/32", "a", ""},
		{"192.0.2.1", "2001:db9::", "", "", "", ""},
		{"", "", "", "", "", ""},
	} {
		ev := event(tc.source, tc.destination)
		if err := n.mark(ev); err != nil {
			t.Fatal(err)
		}
		a := ev.Attributes
		if ev.ThreatMatch != (tc.feed != "") || a["threat.field"] != tc.field || a["threat.indicator"] != tc.indicator ||
			a["threat.feed"] != tc.feed || a["threat.description"] != tc.description {
			t.Errorf("%s to %s: match %v, %v", tc.source, tc.destination, ev.ThreatMatch, a)
		}
	}
}

// One enricher crashes, one fails, one never loads and one hangs. The event and
// the data of the working one are unharmed, and nothing waits for the others.
func TestBrokenEnrichersCostOnlyTheirOwnData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logged bytes.Buffer
		s := &Set{log: slog.New(slog.NewJSONHandler(&logged, nil)), every: time.Minute}
		ready := func(f lookup) func(context.Context) (lookup, error) {
			return func(context.Context) (lookup, error) { return f, nil }
		}
		stuck := make(chan struct{})
		s.add("crashes", ready(func(ev *schema.Event) error { panic("secret " + ev.Raw) }))
		s.add("crashes_loading", func(context.Context) (lookup, error) { panic("x") })
		s.add("fails", ready(func(*schema.Event) error { return errors.New("no luck") }))
		s.add("missing", func(context.Context) (lookup, error) { return nil, os.ErrNotExist })
		s.add("hangs", func(context.Context) (lookup, error) { <-stuck; return nil, nil })
		s.add("works", ready(func(ev *schema.Event) error { ev.AssetCriticality = "high"; return nil }))

		ctx, cancel := context.WithCancel(t.Context())
		started := time.Now()
		s.Start(ctx)
		if d := time.Since(started); d != startTimeout {
			t.Errorf("Start returned after %s, want %s", d, startTimeout)
		}
		for range 3 {
			ev := event("203.0.113.9", "")
			ev.Raw = "password=hunter2"
			s.Apply(ev)
			if ev.AssetCriticality != "high" || ev.Raw != "password=hunter2" || ev.SourceIP == nil {
				t.Errorf("event was damaged: %+v", ev)
			}
		}
		for name, want := range map[string][2]float64{
			"crashes": {0, 3}, "crashes_loading": {1, 3}, "fails": {0, 3}, "missing": {1, 3}, "hangs": {0, 3}, "works": {0, 0},
		} {
			if got := [2]float64{count(name, "load"), count(name, "lookup")}; got != want {
				t.Errorf("%s: %v failures to load and look up, want %v", name, got, want)
			}
		}
		// Later loads go on, are counted, and aren't logged again.
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if n := count("missing", "load"); n != 4 {
			t.Errorf("tried to load %v times, want 4", n)
		}
		for text, want := range map[string]int{
			`"enricher":"crashes"`: 5, // loaded 4 times, and the first crash
			`"enricher":"missing"`: 1, `"enricher":"crashes_loading"`: 1, "secret": 0, "hunter2": 0,
		} {
			if n := strings.Count(logged.String(), text); n != want {
				t.Errorf("%s was logged %d times, want %d:\n%s", text, n, want, logged.String())
			}
		}
		cancel()
		close(stuck)
	})
}
