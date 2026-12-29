package alert

import "testing"

func TestRiskScore(t *testing.T) {
	for _, tc := range []struct {
		level, criticality string
		threat             bool
		want               int
	}{
		{"informational", "", false, 10},
		{"low", "low", false, 25},
		{"medium", "medium", false, 50},
		{"high", "high", false, 75},
		{"high", "", true, 80},
		{"critical", "critical", false, 100},
		{"critical", "critical", true, 100}, // never more
		{"medium", "critical", true, 80},
	} {
		if got := RiskScore(tc.level, tc.criticality, tc.threat); got != tc.want {
			t.Errorf("%s on a %q host, threat %v: %d, want %d", tc.level, tc.criticality, tc.threat, got, tc.want)
		}
	}
}

func TestHigher(t *testing.T) {
	order := []string{"", "low", "medium", "high", "critical"}
	for i, a := range order {
		for j, b := range order {
			if got := Higher(a, b); got != order[max(i, j)] {
				t.Errorf("Higher(%q, %q) = %q", a, b, got)
			}
		}
	}
}
