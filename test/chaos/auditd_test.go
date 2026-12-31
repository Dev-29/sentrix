//go:build chaos

package chaos

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/test/stack"
)

// auditSource is the log of auditd on a busy computer, where the lines of up to eight
// events come mixed.
type auditSource struct{ *fileSource }

func newAuditSource(t *testing.T, s *stack.Stack, random func(uint64) *rand.Rand) source {
	return &auditSource{followed(t, s, random, &logFile{path: filepath.Join(s.Dir, "audit.log"), next: auditLines()}, "linux.audit")}
}

const linesPerEvent = 4

func auditLines() func(random *rand.Rand, n, to int) (string, int) {
	var open [][]string // the rest of each event that isn't written yet
	return func(random *rand.Rand, n, to int) (string, int) {
		var lines strings.Builder
		for range 1 + random.IntN(400) {
			if n < to && len(open) < 8 && (len(open) == 0 || random.IntN(2) == 0) {
				id := fmt.Sprintf("msg=audit(%d.%03d:%d):", time.Now().Unix(), n%1000, n)
				open = append(open, []string{
					"type=SYSCALL " + id + " arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c a2=0 items=1 pid=811 auid=1000 uid=1001 comm=\"cat\" " +
						fmt.Sprintf("exe=\"/usr/bin/cat\" key=\"sentrix_refused\"\x1dSYSCALL=openat AUID=\"alice\" UID=\"seq%06d\"\n", n),
					"type=CWD " + id + " cwd=\"/\"\n",
					"type=PATH " + id + " item=0 name=\"/etc/shadow\" nametype=NORMAL\n",
					"type=PROCTITLE " + id + " proctitle=636174002F6574632F736861646F77\n",
				})
				n++
			}
			if len(open) == 0 {
				break
			}
			i := random.IntN(len(open))
			lines.WriteString(open[i][0])
			if open[i] = open[i][1:]; len(open[i]) == 0 {
				open = append(open[:i], open[i+1:]...)
			}
		}
		// Nothing may be left when the last event has begun.
		for ; n == to && len(open) > 0; open = open[1:] {
			lines.WriteString(strings.Join(open[0], ""))
		}
		return lines.String(), n
	}
}

// query counts an event if each of its lines is stored once, under a single ID. auditd
// can rotate its log within an event. Then the event is stored in two parts.
func (a *auditSource) query() string {
	return fmt.Sprintf(`SELECT sum(stored), count(), countIf(stored = %[1]d), countIf(different = %[1]d), countIf(stored > %[1]d),
		concat('seq', leftPad(toString(min(number)), 6, '0')), concat('seq', leftPad(toString(max(number)), 6, '0'))
		FROM (SELECT toUInt64(extract(line, 'audit\\([0-9.]+:([0-9]+)\\)')) AS number, count() AS stored, uniqExact(line) AS different
			FROM (SELECT DISTINCT event_id, raw FROM events) ARRAY JOIN splitByChar('\n', raw) AS line GROUP BY number)`, linesPerEvent)
}
