package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"github.com/divergedev/converge/pkg/dlp"
)

const (
	maxSinkResponseBytes = 64 << 10
	maxTeamsCardItems    = 25
	digestIssueMarkerFmt = "<!-- converge-escalation-digest:%s:%s -->"
)

// DigestSink delivers a zero-PII DigestBatch to an external notification system or tracking issue.
type DigestSink interface {
	Name() string
	DeliverDigest(ctx context.Context, batch DigestBatch) error
}

func newFailClosedHTTPClient(hc *http.Client) *http.Client {
	var c http.Client
	if hc != nil {
		c = *hc
	} else {
		c = http.Client{Timeout: 10 * time.Second}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}

// CloudEventsSink emits CloudEvents v1.0 JSON with optional HMAC-SHA256 body signing.
type CloudEventsSink struct {
	SinkName              string
	EndpointURL           string
	Source                string
	HMACSecret            string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
}

// Name implements DigestSink.
func (s *CloudEventsSink) Name() string { return s.SinkName }

// DeliverDigest posts a CloudEvents v1.0 JSON envelope representing batch.
func (s *CloudEventsSink) DeliverDigest(ctx context.Context, batch DigestBatch) error {
	if err := validateSinkURL(s.EndpointURL, s.AllowInsecureLoopback); err != nil {
		return fmt.Errorf("notify/cloudevents %q: %w", s.SinkName, err)
	}
	src := strings.TrimSpace(s.Source)
	if src == "" {
		src = "https://converge.divergedev.io/" + batch.DataRegion
	}
	id := fmt.Sprintf("digest-%s-%s-%d", s.SinkName, sanitizeMarkerToken(batch.Team), batch.GeneratedAt.UTC().UnixNano())
	envelope := map[string]any{
		"specversion":     "1.0",
		"type":            "io.divergedev.converge.escalation_digest.v1",
		"source":          src,
		"id":              id,
		"time":            batch.GeneratedAt.UTC().Format(time.RFC3339),
		"datacontenttype": "application/json",
		"data":            batch,
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("notify/cloudevents %q: marshal: %w", s.SinkName, err)
	}
	if hits := dlp.CheckText(string(payload)); len(hits) > 0 {
		return fmt.Errorf("notify/cloudevents %q: DLP blocked payload (%s)", s.SinkName, strings.Join(hits, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.EndpointURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	if sec := strings.TrimSpace(s.HMACSecret); sec != "" {
		mac := hmac.New(sha256.New, []byte(sec))
		_, _ = mac.Write(payload)
		req.Header.Set("X-Converge-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return sendWebhookRequest(newFailClosedHTTPClient(s.HTTPClient), req, "cloudevents", s.SinkName)
}

// TeamsAdaptiveCardSink delivers a compact MS Teams Adaptive Card v1.4 message capped to stay under Teams payload limits.
type TeamsAdaptiveCardSink struct {
	SinkName              string
	WebhookURL            string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
}

// Name implements DigestSink.
func (s *TeamsAdaptiveCardSink) Name() string { return s.SinkName }

// DeliverDigest posts an Adaptive Card v1.4 payload summarizing batch.
func (s *TeamsAdaptiveCardSink) DeliverDigest(ctx context.Context, batch DigestBatch) error {
	if err := validateSinkURL(s.WebhookURL, s.AllowInsecureLoopback); err != nil {
		return fmt.Errorf("notify/teams %q: %w", s.SinkName, err)
	}
	card := buildTeamsAdaptiveCard(batch)
	payload, err := json.Marshal(card)
	if err != nil {
		return fmt.Errorf("notify/teams %q: marshal: %w", s.SinkName, err)
	}
	if hits := dlp.CheckText(string(payload)); len(hits) > 0 {
		return fmt.Errorf("notify/teams %q: DLP blocked payload (%s)", s.SinkName, strings.Join(hits, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return sendWebhookRequest(newFailClosedHTTPClient(s.HTTPClient), req, "teams", s.SinkName)
}

func buildTeamsAdaptiveCard(batch DigestBatch) map[string]any {
	title := "Converge Escalation Digest"
	if batch.Immediate {
		title = "Converge Security Escalation"
	}
	if batch.Team != "" {
		title += " — " + batch.Team
	}
	body := []map[string]any{
		{
			"type":   "TextBlock",
			"size":   "Medium",
			"weight": "Bolder",
			"text":   title,
		},
		{
			"type":     "TextBlock",
			"isSubtle": true,
			"spacing":  "None",
			"text":     fmt.Sprintf("%d escalated item(s) • region=%s • %s", batch.TotalItems, batch.DataRegion, batch.GeneratedAt.UTC().Format(time.RFC3339)),
		},
	}
	if len(batch.Clusters) > 0 {
		lines := make([]string, 0, len(batch.Clusters))
		for _, cl := range batch.Clusters {
			lines = append(lines, fmt.Sprintf("- **%s**: %d items across %d repos (%d teams)", cl.NormalizedReason, cl.ItemCount, cl.RepoCount, cl.TeamCount))
		}
		body = append(body, map[string]any{
			"type": "TextBlock",
			"wrap": true,
			"text": "**Systemic Clusters**\n" + strings.Join(lines, "\n"),
		})
	}
	limit := len(batch.Items)
	if limit > maxTeamsCardItems {
		limit = maxTeamsCardItems
	}
	if limit > 0 {
		facts := make([]map[string]string, 0, limit+1)
		for _, it := range batch.Items[:limit] {
			val := it.NormalizedReason
			if it.SLABreached {
				val += " (SLA breached)"
			}
			if it.ShortSHA != "" {
				val += " [" + it.ShortSHA + "]"
			}
			facts = append(facts, map[string]string{
				"title": fmt.Sprintf("%s!%s", it.RepoPath, it.ChangeID),
				"value": val,
			})
		}
		if len(batch.Items) > limit {
			facts = append(facts, map[string]string{
				"title": "Additional",
				"value": fmt.Sprintf("+%d more in Converge Studio", len(batch.Items)-limit),
			})
		}
		body = append(body, map[string]any{
			"type":  "FactSet",
			"facts": facts,
		})
	}
	content := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	if batch.StudioURL != "" {
		content["actions"] = []map[string]any{
			{
				"type":  "Action.OpenUrl",
				"title": "Open Converge Studio",
				"url":   batch.StudioURL,
			},
		}
	}
	return map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content":     content,
			},
		},
	}
}

// ForgeIssueSink upserts a deterministic zero-PII tracking issue via converge.IssueUpserter.
type ForgeIssueSink struct {
	SinkName string
	RepoPath string
	Labels   []string
	Upserter converge.IssueUpserter
}

// Name implements DigestSink.
func (s *ForgeIssueSink) Name() string { return s.SinkName }

// DeliverDigest formats batch into deterministic markdown and calls Upserter.UpsertIssue.
func (s *ForgeIssueSink) DeliverDigest(ctx context.Context, batch DigestBatch) error {
	if s.Upserter == nil {
		return errors.New("notify/forge_issue: issue upserter is not configured")
	}
	teamKey := sanitizeMarkerToken(batch.Team)
	if teamKey == "" {
		teamKey = "all"
	}
	marker := fmt.Sprintf(digestIssueMarkerFmt, sanitizeMarkerToken(s.SinkName), teamKey)
	title := fmt.Sprintf("[Converge Escalation Digest] %s (%s)", teamKey, batch.DataRegion)
	if batch.Immediate {
		title = fmt.Sprintf("[Converge Security Escalation] %s (%s)", teamKey, batch.DataRegion)
	}
	body := formatDigestMarkdown(marker, batch)
	if hits := dlp.CheckText(body); len(hits) > 0 {
		return fmt.Errorf("notify/forge_issue %q: DLP blocked body (%s)", s.SinkName, strings.Join(hits, ","))
	}
	_, err := s.Upserter.UpsertIssue(ctx, s.RepoPath, marker, title, body, s.Labels)
	return err
}

func formatDigestMarkdown(marker string, batch DigestBatch) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n## Converge Escalation Digest — `%s`\n\n", marker, sanitizeMarkerToken(batch.Team))
	fmt.Fprintf(&b, "- **Region:** `%s`\n", sanitizeMarkerToken(batch.DataRegion))
	fmt.Fprintf(&b, "- **Generated:** `%s`\n", batch.GeneratedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Escalated Items:** `%d`\n", batch.TotalItems)
	if batch.StudioURL != "" {
		fmt.Fprintf(&b, "- **Studio:** %s\n", batch.StudioURL)
	}
	if len(batch.Clusters) > 0 {
		b.WriteString("\n### Systemic Clusters\n\n")
		b.WriteString("| Reason | Items | Repos | Teams | Sample Repos |\n|---|---:|---:|---:|---|\n")
		for _, cl := range batch.Clusters {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %s |\n",
				cl.NormalizedReason, cl.ItemCount, cl.RepoCount, cl.TeamCount, strings.Join(cl.SampleRepos, ", "))
		}
	}
	if len(batch.Items) > 0 {
		b.WriteString("\n### Escalated Changes\n\n")
		b.WriteString("| Change | Reason | Domain | SHA | SLA |\n|---|---|---|---|---|\n")
		for _, it := range batch.Items {
			ref := fmt.Sprintf("%s!%s", it.RepoPath, it.ChangeID)
			if it.ChangeURL != "" {
				ref = fmt.Sprintf("[%s](%s)", ref, it.ChangeURL)
			}
			sla := "—"
			if it.SLABreached {
				sla = "BREACHED"
				if len(it.Leads) > 0 {
					sla += " (" + strings.Join(it.Leads, ", ") + ")"
				}
			}
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` | %s |\n",
				ref, it.NormalizedReason, it.FaultDomain, it.ShortSHA, sla)
		}
	}
	b.WriteString("\n_Zero-PII Class B metadata digest generated by Converge._\n")
	return b.String()
}

// BuildSinksFromPolicy constructs configured DigestSinks from policy.
// Sinks referencing an unset url_env are skipped cleanly so secrets can be provisioned progressively.
func BuildSinksFromPolicy(
	policy NotificationPolicy,
	upserter converge.IssueUpserter,
	studioBaseURL string,
	envLookup func(string) string,
) (map[string]DigestSink, error) {
	if envLookup == nil {
		envLookup = func(string) string { return "" }
	}
	out := make(map[string]DigestSink, len(policy.Sinks))
	for name, cfg := range policy.Sinks {
		typ := strings.ToLower(strings.TrimSpace(cfg.Type))
		switch typ {
		case SinkTypeCloudEvents:
			endpoint := strings.TrimSpace(cfg.URL)
			if endpoint == "" && strings.TrimSpace(cfg.URLEnv) != "" {
				endpoint = strings.TrimSpace(envLookup(strings.TrimSpace(cfg.URLEnv)))
			}
			if endpoint == "" {
				continue
			}
			if err := validateSinkURL(endpoint, cfg.AllowInsecureLoopback); err != nil {
				return nil, fmt.Errorf("notify: sink %q: %w", name, err)
			}
			secret := ""
			if envName := strings.TrimSpace(cfg.HMACSecretEnv); envName != "" {
				secret = strings.TrimSpace(envLookup(envName))
			}
			source := strings.TrimRight(strings.TrimSpace(studioBaseURL), "/")
			out[name] = &CloudEventsSink{
				SinkName:              name,
				EndpointURL:           endpoint,
				Source:                source,
				HMACSecret:            secret,
				AllowInsecureLoopback: cfg.AllowInsecureLoopback,
			}
		case SinkTypeTeams:
			endpoint := strings.TrimSpace(cfg.URL)
			if endpoint == "" && strings.TrimSpace(cfg.URLEnv) != "" {
				endpoint = strings.TrimSpace(envLookup(strings.TrimSpace(cfg.URLEnv)))
			}
			if endpoint == "" {
				continue
			}
			if err := validateSinkURL(endpoint, cfg.AllowInsecureLoopback); err != nil {
				return nil, fmt.Errorf("notify: sink %q: %w", name, err)
			}
			out[name] = &TeamsAdaptiveCardSink{
				SinkName:              name,
				WebhookURL:            endpoint,
				AllowInsecureLoopback: cfg.AllowInsecureLoopback,
			}
		case SinkTypeForgeIssue:
			if upserter == nil {
				continue
			}
			out[name] = &ForgeIssueSink{
				SinkName: name,
				RepoPath: strings.Trim(strings.TrimSpace(cfg.RepoPath), "/"),
				Labels:   trimNonEmpty(cfg.Labels),
				Upserter: upserter,
			}
		default:
			return nil, fmt.Errorf("notify: unsupported sink type %q for %q", cfg.Type, name)
		}
	}
	return out, nil
}

func sendWebhookRequest(client *http.Client, req *http.Request, kind, sinkName string) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("notify/%s %q: send: %w", kind, sinkName, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSinkResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notify/%s %q: HTTP %d", kind, sinkName, resp.StatusCode)
	}
	return nil
}

func sanitizeMarkerToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
