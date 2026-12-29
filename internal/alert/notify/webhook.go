package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/store/postgres"
)

// webhookChannel posts to any receiver, with a signature as described at
// https://www.standardwebhooks.com, for which there are libraries in many languages.
type webhookChannel struct {
	client *http.Client
	url    string
	key    []byte
}

type webhookBody struct {
	Type      string       `json:"type"`
	Timestamp time.Time    `json:"timestamp"`
	Data      webhookAlert `json:"data"`
}

type webhookAlert struct {
	AlertID           int64             `json:"alert_id"`
	RuleID            string            `json:"rule_id"`
	Title             string            `json:"title"`
	Level             string            `json:"level"`
	Status            postgres.Status   `json:"status"`
	RiskScore         int               `json:"risk_score"`
	Detail            string            `json:"detail"`
	Group             map[string]string `json:"group"`
	FirstEventAt      time.Time         `json:"first_event_at"`
	LastEventAt       time.Time         `json:"last_event_at"`
	Events            int               `json:"events"`
	EvidenceTruncated bool              `json:"evidence_truncated"`
	AssetCriticality  string            `json:"asset_criticality"`
	ThreatMatch       bool              `json:"threat_match"`
}

func (c *webhookChannel) send(ctx context.Context, n postgres.Notification) error {
	a, now := n.Alert, time.Now().UTC()
	group := map[string]string{}
	for _, g := range a.Group {
		group[g.Field] = g.Value
	}
	body, err := json.Marshal(webhookBody{"alert.created", now, webhookAlert{
		AlertID: a.ID, RuleID: a.RuleID, Title: a.Title, Level: a.Level, Status: a.Status, RiskScore: a.RiskScore, Detail: a.Detail, Group: group,
		FirstEventAt: a.FirstEventAt.UTC(), LastEventAt: a.LastEventAt.UTC(), Events: a.Events, EvidenceTruncated: a.EvidenceTruncated,
		AssetCriticality: a.AssetCriticality, ThreatMatch: a.ThreatMatch,
	}})
	if err != nil {
		return &failure{reason: err.Error(), refused: true}
	}
	id := fmt.Sprintf("alert-%d", a.ID) // the same for each attempt, so that the receiver can drop repeats
	return post(ctx, c.client, c.url, map[string]string{
		"webhook-id": id, "webhook-timestamp": strconv.FormatInt(now.Unix(), 10), "webhook-signature": sign(c.key, id, now, body),
	}, body)
}

// sign covers the ID and the time too, so that nobody can send an old message again.
func sign(key []byte, id string, at time.Time, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%s.%d.%s", id, at.Unix(), body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// signingKey reads a secret such as whsec_ and the base64 form of 24 to 64 bytes.
func signingKey(secret string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) < 24 || len(key) > 64 {
		return nil, errors.New("notify.webhook_secret must be the base64 form of 24 to 64 random bytes; create one with: openssl rand -base64 32")
	}
	return key, nil
}
