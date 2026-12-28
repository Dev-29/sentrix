package queue

import "testing"

func TestSubjectToken(t *testing.T) {
	for in, want := range map[string]string{
		"linux.auth": "linux.auth", "Linux Auth": "linux_auth", "a.>": "a._", "*": "_",
		"..": "_._._", ".a.": "_.a._", "": "_", "x\r\nPUB y": "x__pub_y", "é": "_",
	} {
		if got := subjectToken(in); got != want {
			t.Errorf("subjectToken(%q) = %q, want %q", in, got, want)
		}
	}
}
