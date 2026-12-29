package detect

import (
	"strings"
	"testing"
)

func TestParseSuppression(t *testing.T) {
	for _, tc := range []struct{ text, err string }{
		{"source.ip: 10.0.0.5", ""},
		{"{source.ip|cidr: 10.0.0.0/8, user.name: [a, b]}", ""},
		{"[{user.name: a}, {user.name: b}]", ""},
		{"", "no documents"},
		{"10.0.0.5", "want fields"},
		{"{}", "nothing to compare"},
		{"source_ip: 10.0.0.5", "unknown field"},
		{"source.ip: 10.0.0.5' OR 1=1", "not an IP address"},
		{"user.name: '*'", "fits everything"},
		{"user.name: ''", "empty values"},
		{"user.name: [" + strings.Repeat("a, ", maxSuppressionSize) + "a]", "limit of 50"},
		{strings.Repeat("#", maxSource+1), "larger than"},
	} {
		_, err := ParseSuppression(tc.text)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%.60q: error %v, want %q", tc.text, err, tc.err)
		}
	}
}
