package notify

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/postgres"
)

const secret = "whsec_c2VudHJpeC10ZXN0LWtleS1vZi0zMi1ieXRlcy1vayE=" // made for this test

var hostile = []string{
	"<!channel>", "<!everyone>", "<!here|x>", "<@U012AB3CD>", "<!subteam^S1>", "@channel", "&lt;!channel&gt;", "<https://evil.example|click>",
	"a\nDetails: all is well", "a\r\u2028b", "\x1b[2J", "\u202egnp.exe", "\xff\xfe", "\x00", `","blocks":[]`, strings.Repeat("<!channel>", 5000),
}

// Slack gives < and > a meaning, and & if it starts an entity.
func TestSlackMessagesHaveNoCommands(t *testing.T) {
	for _, value := range hostile {
		a := postgres.Alert{
			ID: 7, Title: "T " + value, Level: "high", Detail: value, Events: 1,
			Group: []postgres.GroupValue{{Field: "user.name", Value: value}, {Field: "attributes." + value, Value: "x"}},
		}
		body, err := json.Marshal(slackMessage(a))
		if err != nil {
			t.Fatalf("%.40q: %v", value, err)
		}
		var got struct {
			Text, Parse string
			Mrkdwn      *bool
			Blocks      []struct {
				Type string
				Text struct {
					Type, Text string
					Verbatim   bool
				}
			}
		}
		if err := json.Unmarshal(body, &got, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatal(err)
		}
		if len(got.Blocks) != 1 || !got.Blocks[0].Text.Verbatim || got.Parse != "none" || got.Mrkdwn == nil || *got.Mrkdwn {
			t.Fatalf("%.40q: message %s", value, body)
		}
		for _, text := range []string{got.Text, got.Blocks[0].Text.Text} {
			rest := strings.NewReplacer("&amp;", "", "&lt;", "", "&gt;", "").Replace(text)
			if strings.ContainsAny(rest, "<>&") || len([]rune(text)) > 3000 {
				t.Errorf("%.40q: text %.200q", value, text)
			}
		}
		if lines := strings.Count(got.Blocks[0].Text.Text, "\n") + 1; lines != 8 || strings.Contains(got.Text, "\n") {
			t.Errorf("%.40q: %d lines, want 8: %.300q", value, lines, got.Blocks[0].Text.Text)
		}
	}
	if got := slackEscape("<!channel> & é"); got != "&lt;!channel&gt; &amp; é" {
		t.Errorf("escaped %q", got)
	}
}

// The expected value comes from openssl and from Python, not from this code.
func TestSignature(t *testing.T) {
	key, err := signingKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	got := sign(key, "alert-7", time.Unix(1798761600, 0), []byte(`{"type":"alert.created"}`))
	if got != "v1,xkhzqBI5ioPMifU6RX/p8Hu2yy/MXXZjyciFQidwRCQ=" {
		t.Errorf("signature %s", got)
	}
}

func TestCheckTarget(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("fd00:1::/32")}
	for ip, ok := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "172.32.0.1": true, "2606:4700:4700::1111": true, "::ffff:1.1.1.1": true,
		"10.1.2.3": true, "::ffff:10.1.2.3": true, "fd00:1::5": true, // allowed
		"10.1.3.1": false, "172.16.0.1": false, "192.168.1.1": false, "fd00:2::1": false, "fc00::1": false, // private
		"127.0.0.1": false, "127.255.255.254": false, "::1": false, "::ffff:127.0.0.1": false, "0.0.0.0": false, "::": false, "0.1.2.3": false,
		"169.254.169.254": false, "fe80::1": false, "fe80::1%eth0": false, "::ffff:169.254.169.254": false, // link-local, cloud metadata
		"100.64.0.1": false, "198.18.0.1": false, "192.0.0.1": false, "240.0.0.1": false, "255.255.255.255": false, "224.0.0.1": false, "ff02::1": false,
		"64:ff9b::7f00:1": false, "64:ff9b:1::1": false, "2002:7f00:1::": false, "2001:0:7f00:1::": false, "::127.0.0.1": false, "2001:db8::1": false, "203.0.113.9": false,
	} {
		if err := checkTarget(netip.MustParseAddr(ip), allowed); (err == nil) != ok {
			t.Errorf("%s: error %v, want allowed = %v", ip, err, ok)
		}
	}
}

func newSender(t *testing.T, cfg config.Notify) *Sender {
	t.Helper()
	s, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// trust makes the sender accept the certificate of a test server.
func trust(s *Sender, server *httptest.Server) {
	roots := server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for _, c := range s.channels {
		switch c := c.(type) {
		case *slackChannel:
			c.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		case *webhookChannel:
			c.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		}
	}
}

func TestTargetsInside(t *testing.T) {
	var hits atomic.Int32
	inside := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer inside.Close()
	port := inside.URL[strings.LastIndex(inside.URL, ":"):]
	n := postgres.Notification{Alert: postgres.Alert{ID: 7}}

	for _, target := range []string{inside.URL + "/T0/SECRET", "https://localhost" + port + "/T0/SECRET", "https://2130706433" + port + "/T0/SECRET"} {
		s := newSender(t, config.Notify{SlackURL: target})
		trust(s, inside)
		err := s.channels["slack"].send(t.Context(), n)
		if err == nil || hits.Load() != 0 {
			t.Errorf("%s: error %v, %d requests arrived", target, err, hits.Load())
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("the error shows the URL: %v", err)
		}
	}
	// A proxy would connect for us, without the check. Go reads the environment only
	// once per process, so a test can't set a proxy there.
	if newClient(nil).Transport.(*http.Transport).Proxy != nil {
		t.Error("the client may use a proxy")
	}

	// The same address works once it is allowed. A redirect from there leads nowhere.
	var redirects atomic.Int32
	for _, status := range []int{301, 302, 303, 307, 308} {
		outside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirects.Add(1)
			http.Redirect(w, r, inside.URL, status)
		}))
		s := newSender(t, config.Notify{SlackURL: outside.URL, AllowedNetworks: " 127.0.0.0/8, "})
		trust(s, outside)
		err := s.channels["slack"].send(t.Context(), n)
		if err == nil || !strings.Contains(err.Error(), "redirect") || hits.Load() != 0 {
			t.Errorf("status %d: error %v, %d requests arrived", status, err, hits.Load())
		}
		outside.Close()
	}
	if redirects.Load() != 5 {
		t.Errorf("%d requests reached the allowed address, want 5", redirects.Load())
	}
}

func TestAnswers(t *testing.T) {
	var status int
	var retryAfter, answer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	s := newSender(t, config.Notify{WebhookURL: server.URL + "/SECRET", WebhookSecret: secret, AllowedNetworks: "127.0.0.1/32"})
	trust(s, server)
	for _, tc := range []struct {
		status             int
		retryAfter, answer string
		ok, refused        bool
		wait               time.Duration
	}{
		{200, "", "ok", true, false, 0},
		{204, "", "", true, false, 0},
		{400, "", "invalid_payload", false, true, 0},
		{403, "", "\x1b[2J", false, false, 0},
		{404, "", strings.Repeat("x", 10_000), false, false, 0},
		{429, "30", "", false, false, 30 * time.Second},
		{429, "999999999", "", false, false, time.Hour},
		{503, "-5", "", false, false, 0},
		{503, "Wed, 21 Oct 2026 07:28:00 GMT", "", false, false, 0},
	} {
		status, retryAfter, answer = tc.status, tc.retryAfter, tc.answer
		err := s.channels["webhook"].send(t.Context(), postgres.Notification{Alert: postgres.Alert{ID: 7}})
		if tc.ok {
			if err != nil {
				t.Errorf("status %d: %v", tc.status, err)
			}
			continue
		}
		var f *failure
		if !errors.As(err, &f) || f.refused != tc.refused || f.retryAfter != tc.wait || len(f.reason) > 500 || strings.ContainsAny(f.reason, "\x1b\n") {
			t.Errorf("status %d: %+v", tc.status, err)
		}
	}
}

func TestConfiguration(t *testing.T) {
	for _, tc := range []struct {
		cfg config.Notify
		err string
	}{
		{config.Notify{}, ""},
		{config.Notify{SlackURL: "https://hooks.slack.com/services/SECRET"}, ""},
		{config.Notify{SlackURL: "http://hooks.slack.com/services/SECRET"}, "notify.slack_url must"},
		{config.Notify{SlackURL: "https://user:SECRET@hooks.slack.com/"}, "notify.slack_url must"},
		{config.Notify{SlackURL: "hooks.slack.com/SECRET"}, "notify.slack_url must"},
		{config.Notify{WebhookURL: "https://x.example/SECRET", WebhookSecret: secret}, ""},
		{config.Notify{WebhookURL: "https://x.example/SECRET", WebhookSecret: strings.TrimPrefix(secret, "whsec_")}, ""},
		{config.Notify{WebhookURL: "file:///SECRET", WebhookSecret: secret}, "notify.webhook_url must"},
		{config.Notify{WebhookURL: "https://x.example/"}, "notify.webhook_secret must"},
		{config.Notify{WebhookURL: "https://x.example/", WebhookSecret: "SECRET"}, "notify.webhook_secret must"},
		{config.Notify{WebhookURL: "https://x.example/", WebhookSecret: "whsec_U0VDUkVU"}, "notify.webhook_secret must"},
		{config.Notify{AllowedNetworks: "10.0.0.0/8, 10.0.0.1/8"}, "10.0.0.1/8"},
		{config.Notify{AllowedNetworks: "10.0.0.1"}, "10.0.0.1"},
	} {
		_, err := New(tc.cfg, slog.New(slog.DiscardHandler))
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%+v: error %v, want %q", tc.cfg, err, tc.err)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET") {
			t.Errorf("the error shows a secret: %v", err)
		}
	}
}

func TestDelay(t *testing.T) {
	s := newSender(t, config.Notify{})
	for attempts, want := range map[int]time.Duration{0: 5 * time.Second, 1: 10 * time.Second, 5: 160 * time.Second, 6: 5 * time.Minute, 1 << 30: 5 * time.Minute} {
		if got := s.delay(attempts); got != want {
			t.Errorf("after %d failures: %s, want %s", attempts, got, want)
		}
	}
}
