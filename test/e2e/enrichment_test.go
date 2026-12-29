//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

func TestParsingAndEnrichment(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	file := func(name, content string) string {
		t.Helper()
		path := filepath.Join(s.Dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	countries, asns := filepath.Join(s.Dir, "country.mmdb"), filepath.Join(s.Dir, "asn.mmdb")
	testenv.WriteCountries(t, countries, map[string]string{"203.0.113.0/24": "AE", "2001:db8::/32": "NO"})
	testenv.WriteASNs(t, asns, map[string]uint32{"203.0.113.0/24": 64500})
	s.Setenv("SIEM_ENRICHMENT_GEOIP_COUNTRY_FILE", countries)
	s.Setenv("SIEM_ENRICHMENT_GEOIP_ASN_FILE", asns)
	for _, args := range [][]string{
		{"admin", "assets", "import", file("assets.csv", "host_name,criticality,description\nWEB01,high,public web server\n")},
		{"admin", "threats", "import", "--feed", "test", file("threats.csv", "indicator,description\n203.0.113.0/28,scanner\n")},
	} {
		out, err := s.Siem(args...)
		t.Logf("siem %s\n%s", strings.Join(args[:3], " "), out)
		if err != nil || !strings.Contains(out, "imported 1 ") {
			t.Fatalf("import: %v", err)
		}
	}

	// Two processes, so that the processor can restart on its own.
	s.Role(t, "gateway")
	processor := s.Role(t, "processor")
	authLog, accessLog, appLog := file("auth.log", ""), file("access.log", ""), file("app.log", "")
	s.Agent(t, authLog, zone, func(a *config.Agent) {
		a.Inputs = append(a.Inputs,
			config.Input{Path: accessLog, SourceType: "nginx.access", Timezone: "UTC"},
			config.Input{Path: appLog, SourceType: "json", Timezone: "UTC"})
	})

	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(time.Second)
	total := 0
	// store appends a line and returns the event it becomes.
	store := func(path, line string) schema.Event {
		t.Helper()
		appendTo(t, path, line+"\n")
		total++
		for _, e := range waitFor(t, s, total) {
			if e.Raw == line {
				return e
			}
		}
		t.Fatalf("no event for %s", line)
		return schema.Event{}
	}
	ssh := func(port int) string {
		return fmt.Sprintf("%s web01 sshd[811]: Failed password for root from 203.0.113.9 port %d ssh2", at.In(loc).Format("Jan _2 15:04:05"), port)
	}
	enriched := func(e schema.Event) bool {
		return e.SourceGeoCountry == "AE" && e.SourceASN != nil && *e.SourceASN == 64500 && e.AssetCriticality == "high" &&
			e.ThreatMatch && e.Attributes["threat.feed"] == "test"
	}

	// The processor loads all data before it takes the first event.
	e := store(authLog, strings.Replace(ssh(1), "Failed password for root from 203.0.113.9 port 1 ssh2",
		"message repeated 5 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]", 1))
	if e.EventCount != 5 || e.EventOutcome != "failure" || e.UserName != "root" || !e.Timestamp.Equal(at) || !enriched(e) {
		t.Errorf("repeated SSH failure: %+v", e)
	}
	e = store(authLog, at.In(loc).Format(time.RFC3339)+" web01 sudo:    alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")
	if e.EventAction != "sudo_command" || e.UserName != "alice" || e.ProcessCommandLine != "/usr/bin/id" || e.AssetCriticality != "high" || e.ThreatMatch {
		t.Errorf("sudo: %+v", e)
	}
	e = store(accessLog, `2001:db8::7 - - [`+at.UTC().Format("02/Jan/2006:15:04:05 -0700")+`] "GET /?q=<script> HTTP/1.1" 404 3 "-" "curl"`)
	if e.EventCategory != "web" || e.SourceGeoCountry != "NO" || e.Attributes["url.query"] != "q=<script>" || !e.Timestamp.Equal(at) || e.ThreatMatch {
		t.Errorf("nginx: %+v", e)
	}
	e = store(appLog, `{"time":"`+at.UTC().Format(time.RFC3339)+`","source":{"ip":"192.0.2.1"},"destination.ip":"203.0.113.1","agent.id":"victim","threat.feed":"forged"}`)
	if e.AgentID != s.AgentID || !e.ThreatMatch || e.Attributes["threat.field"] != "destination.ip" || e.Attributes["threat.feed"] != "test" || !e.Timestamp.Equal(at) {
		t.Errorf("JSON: %+v", e)
	}
	out, err := s.Siem("admin", "search", "--field", "threat.match=true")
	t.Logf("siem admin search --field threat.match=true\n%s", out)
	if err != nil || !strings.Contains(out, "2 events") {
		t.Errorf("search: %v", err)
	}

	// Break every source of data while the processor uses it.
	for _, path := range []string{countries, asns} {
		if err := os.Truncate(path, 100); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := s.Compose("stop", "--timeout", "5", "postgres"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if e := store(authLog, ssh(2)); !enriched(e) {
		t.Errorf("an event while the sources are broken: %+v", e)
	}
	processor.Kill()
	processor = s.Role(t, "processor")
	e = store(authLog, ssh(3))
	if e.ParseStatus != schema.ParseOK || e.UserName != "root" || e.SourceGeoCountry != "" || e.AssetCriticality != "" || e.ThreatMatch {
		t.Errorf("an event after a restart without any source: %+v", e)
	}
	for _, name := range []string{"geoip_country", "geoip_asn", "assets", "threats"} {
		metric := fmt.Sprintf("enrichment_failures_total{enricher=%q,step=%q}", name, "lookup")
		if n, ok := processor.Metric(t.Context(), metric); !ok || n < 1 {
			t.Errorf("%s = %v, want at least 1", metric, n)
		}
	}
}
