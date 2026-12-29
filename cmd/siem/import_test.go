package main

import (
	"fmt"
	"strings"
	"testing"

	"sentrix/internal/store/postgres"
)

func TestReadAssets(t *testing.T) {
	got, err := readAssets(strings.NewReader("\ufeffhost_name, criticality, description\r\n# main site\r\nWeb01,High,\"Shop, public\"\r\ndb01,critical,\r\n"))
	want := []postgres.Asset{{HostName: "web01", Criticality: "high", Description: "Shop, public"}, {HostName: "db01", Criticality: "critical"}}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, %v", got, err)
	}
	const header = "host_name,criticality\n"
	for name, tc := range map[string]struct{ file, want string }{
		"empty file":           {"", "host_name,criticality,description"},
		"no header":            {"web01,high\n", `unknown or repeated column "web01"`},
		"misspelled column":    {"host_name,criticalty\n", `"criticalty"`},
		"missing column":       {"host_name,description\n", "column criticality is missing"},
		"column twice":         {"host_name,host_name,criticality\n", "repeated"},
		"unknown criticality":  {header + "a,low\nweb01,urgent\n", `line 3: criticality "urgent"`},
		"no name":              {header + ",high\n", "line 2: host_name"},
		"twice, in other case": {header + "web01,high\nWEB01,low\n", "line 3"},
		"too few values":       {header + "web01\n", "line 2"},
		"terminal escape":      {header + "\x1b[2J,high\n", "control characters"},
		"invalid UTF-8":        {header + "\xff,high\n", "invalid UTF-8"},
		"long description":     {"host_name,criticality,description\na,low," + strings.Repeat("x", 1001) + "\n", "longer than 1000"},
	} {
		if got, err := readAssets(strings.NewReader(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, error %v; want an error with %q", name, got, err, tc.want)
		}
	}
}

func TestReadIndicators(t *testing.T) {
	got, err := readIndicators(strings.NewReader("description,indicator\nbotnet,203.0.113.9\n,198.51.100.0/24\n,::ffff:192.0.2.1\n,2001:db8::/32\n"))
	if err != nil {
		t.Fatal(err)
	}
	var networks []string
	for _, x := range got {
		networks = append(networks, x.Network.String())
	}
	if s := strings.Join(networks, " "); s != "203.0.113.9/32 198.51.100.0/24 192.0.2.1/32 2001:db8::/32" || got[0].Description != "botnet" {
		t.Errorf("got %v", got)
	}
	for value, want := range map[string]string{
		"evil.example":      "the only kinds that are supported",
		"203.0.113.9/24":    "did you mean 203.0.113.0/24?",
		"0.0.0.0/0":         "too large",
		"10.0.0.0/7":        "too large",
		"::/0":              "too large",
		"fe80::1%eth0":      "not an IP address",
		"203.0.113.9; DROP": "not an IP address",
		"":                  "not an IP address",
	} {
		if got, err := readIndicators(strings.NewReader("indicator,description\n" + value + ",x\n")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, error %v; want an error with %q", value, got, err, want)
		}
	}
	if _, err := readIndicators(strings.NewReader("indicator\n203.0.113.9\n203.0.113.9/32\n")); err == nil || !strings.Contains(err.Error(), "line 3: 203.0.113.9/32 is listed twice") {
		t.Errorf("listed twice: %v", err)
	}
}
