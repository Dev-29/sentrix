package notify

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"sentrix/internal/store/postgres"
)

const maxSlackValue = 300 // characters of one field; Slack takes 3,000 per block

// slackChannel posts to a Slack incoming webhook.
type slackChannel struct {
	client *http.Client
	url    string
}

func (c *slackChannel) send(ctx context.Context, n postgres.Notification) error {
	body, err := json.Marshal(slackMessage(n.Alert))
	if err != nil {
		return &failure{reason: err.Error(), refused: true}
	}
	return post(ctx, c.client, c.url, nil, body)
}

type slackText struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Verbatim bool   `json:"verbatim"`
}

type slackBlock struct {
	Type string    `json:"type"`
	Text slackText `json:"text"`
}

type slackBody struct {
	Text        string       `json:"text"`   // for the preview on a phone
	Parse       string       `json:"parse"`  // of Text
	Mrkdwn      bool         `json:"mrkdwn"` // of Text
	UnfurlLinks bool         `json:"unfurl_links"`
	UnfurlMedia bool         `json:"unfurl_media"`
	Blocks      []slackBlock `json:"blocks"`
}

// slackMessage writes the message. Values from logs could contain mentions such as
// <!channel>, links and line breaks, so every text goes through slackEscape. Verbatim
// also keeps Slack from finding links and names in plain text.
func slackMessage(a postgres.Alert) slackBody {
	title := fmt.Sprintf("%s alert #%d: %s", a.Level, a.ID, slackEscape(a.Title))
	lines := []string{"*" + title + "*", fmt.Sprintf("Risk score: %d", a.RiskScore)}
	if a.Detail != "" {
		lines = append(lines, slackEscape(a.Detail))
	}
	for _, g := range a.Group {
		lines = append(lines, slackEscape(g.Field)+": "+slackEscape(g.Value))
	}
	const layout = "2006-01-02 15:04:05"
	lines = append(lines, "Time: "+a.FirstEventAt.UTC().Format(layout)+" to "+a.LastEventAt.UTC().Format(layout)+" UTC")
	if a.Events > 0 {
		more := ""
		if a.EvidenceTruncated {
			more = "more than "
		}
		lines = append(lines, fmt.Sprintf("Events: %s%d", more, a.Events))
	}
	lines = append(lines, fmt.Sprintf("Details: siem admin alert show %d", a.ID))
	return slackBody{
		Text: title, Parse: "none",
		Blocks: []slackBlock{{"section", slackText{"mrkdwn", strings.Join(lines, "\n"), true}}},
	}
}

var slackEntities = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// slackEscape makes text from a log safe to put into a message. It replaces what
// Slack gives a meaning, along with line breaks and invisible characters, which
// could fake other lines of the message.
func slackEscape(s string) string {
	s = strings.Map(func(r rune) rune {
		if r != ' ' && !unicode.IsPrint(r) {
			return '\ufffd'
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxSlackValue {
		s = string([]rune(s)[:maxSlackValue]) + "…"
	}
	return slackEntities.Replace(s)
}
