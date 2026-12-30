// Package loggen makes up the logs of busy web servers for the load test.
package loggen

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"
)

// Generator makes up the logs of one host. The lines look like those in
// test/testdata/parsers, which come from real programs. Names, addresses and paths
// vary about as much as on a real host, because the disk space that events take
// depends on it. None of the lines should cause an alert.
type Generator struct {
	host   string
	random *rand.Rand
	next   int // counts requests and sessions
}

// New returns the generator for a host.
func New(host string, seed uint64) *Generator {
	return &Generator{host: host, random: rand.New(rand.NewPCG(seed, 0))}
}

var (
	users    = strings.Fields("alice bob carol dave erin frank grace heidi ivan judy mallory niaj olivia peggy rupert sybil trent victor walter deploy backup")
	guesses  = strings.Fields("admin test oracle ubuntu postgres git ftpuser user guest pi")
	pages    = strings.Fields("/ /cart /checkout /login /search /account /orders /help /contact /api/v1/items /api/v1/prices /static/app.js /static/app.css /favicon.ico")
	methods  = strings.Fields("GET GET GET GET GET GET GET HEAD POST POST")
	statuses = []int{200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 206, 301, 302, 304, 304, 304, 404}
	browsers = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%d.1 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64; rv:%[1]d.0) Gecko/20100101 Firefox/%[1]d.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%d.1 Mobile/15E148 Safari/604.1",
	}
	commands = []string{"/usr/bin/apt update", "/usr/bin/systemctl reload nginx", "/usr/bin/journalctl -u nginx", "/usr/bin/tail -n 100 /var/log/nginx/error.log"}
)

func pick[T any](g *Generator, list []T) T { return list[g.random.IntN(len(list))] }

// client returns one of about 130,000 addresses from the range for benchmarks.
func (g *Generator) client() string {
	return netip.AddrFrom4([4]byte{198, 18 + byte(g.random.IntN(2)), byte(g.random.IntN(256)), byte(g.random.IntN(256))}).String()
}

// Access returns a line of nginx's access log. Its time has only seconds, so the t in
// the query has the milliseconds since 1970.
func (g *Generator) Access(now time.Time) string {
	g.next++
	referer := "-"
	if g.random.IntN(3) == 0 {
		referer = "https://shop.example" + pick(g, pages)
	}
	return fmt.Sprintf(`%s - - [%s] "%s %s?t=%d&item=%d HTTP/1.1" %d %d "%s" "%s"`+"\n",
		g.client(), now.UTC().Format("02/Jan/2006:15:04:05 -0700"), pick(g, methods), pick(g, pages), now.UnixMilli(),
		g.next, pick(g, statuses), g.random.IntN(50_000), referer, fmt.Sprintf(pick(g, browsers), 120+g.random.IntN(30)))
}

// Session returns what one login, sudo command, cron job or guessed password leaves
// in auth.log: one to four lines.
func (g *Generator) Session(now time.Time) []string {
	g.next++
	pid, port := 1000+g.next%4_000_000, 1024+g.random.IntN(64_000)
	user, ip := pick(g, users), g.client()
	line := func(program, format string, args ...any) string {
		// Each line a little later than the one before.
		now = now.Add(time.Microsecond * time.Duration(1+g.random.IntN(20)))
		return now.UTC().Format("2006-01-02T15:04:05.000000-07:00") + " " + g.host + " " + program + ": " + fmt.Sprintf(format, args...) + "\n"
	}
	sshd, cron := fmt.Sprintf("sshd-session[%d]", pid), fmt.Sprintf("CRON[%d]", pid)
	switch n := g.random.IntN(10); {
	case n < 4:
		return []string{
			line(sshd, "Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%043d", user, ip, port, g.random.Uint64()),
			line(sshd, "pam_unix(sshd:session): session opened for user %s(uid=1000) by %[1]s(uid=0)", user),
			line(sshd, "Disconnected from user %s %s port %d", user, ip, port),
			line(sshd, "pam_unix(sshd:session): session closed for user %s", user),
		}
	case n < 6:
		return []string{
			line("sudo", "%8s : TTY=pts/%d ; PWD=/home/%[1]s ; USER=root ; COMMAND=%[3]s", user, pid, pick(g, commands)),
			line("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by %s(uid=1000)", user),
			line("sudo", "pam_unix(sudo:session): session closed for user root"),
		}
	case n < 9:
		return []string{
			line(cron, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"),
			line(cron, "pam_unix(cron:session): session closed for user root"),
		}
	default:
		return []string{line(sshd, "Failed password for invalid user %s from %s port %d ssh2", pick(g, guesses), ip, port)}
	}
}

// Attack returns 20 failed logins from an address and then one that succeeds.
func (g *Generator) Attack(now time.Time, from netip.Addr) []string {
	var lines []string
	for i := range 21 {
		result := "Failed"
		if i == 20 {
			result = "Accepted"
		}
		g.next++
		lines = append(lines, fmt.Sprintf("%s %s sshd-session[%d]: %s password for root from %s port %d ssh2\n",
			now.UTC().Format("2006-01-02T15:04:05.000000-07:00"), g.host, 1000+g.next%4_000_000, result, from, 40_000+i))
	}
	return lines
}
