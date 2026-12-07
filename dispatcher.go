package disputealerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EmailMessage represents an alert email sent through a pluggable EmailSender.
type EmailMessage struct {
	To             []string
	Subject        string
	Text           string
	HTML           string
	IdempotencyKey string
}

// EmailSender delivers dispute and refund alert emails.
type EmailSender interface {
	Send(ctx context.Context, msg EmailMessage) error
}

// EmailSenderFunc adapts an ordinary function into an EmailSender.
type EmailSenderFunc func(ctx context.Context, msg EmailMessage) error

func (f EmailSenderFunc) Send(ctx context.Context, msg EmailMessage) error {
	return f(ctx, msg)
}

// RetryPolicy controls exponential backoff retries for transient channel errors.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts including the initial try (default: 3).
	MaxAttempts int
	// InitialBackoff is the delay before the first retry (default: 200ms).
	InitialBackoff time.Duration
	// MaxBackoff caps the delay between retries (default: 5s).
	MaxBackoff time.Duration
	// Multiplier scales backoff on each retry (default: 2.0).
	Multiplier float64
	// DisableJitter removes +/-25% random jitter when true (useful for deterministic tests).
	DisableJitter bool
	// Sleep optionally overrides time-based backoff waiting (useful for unit tests).
	Sleep func(ctx context.Context, d time.Duration) error
}

func (p RetryPolicy) normalized() RetryPolicy {
	out := p
	if out.MaxAttempts <= 0 {
		out.MaxAttempts = 3
	}
	if out.InitialBackoff <= 0 {
		out.InitialBackoff = 200 * time.Millisecond
	}
	if out.MaxBackoff <= 0 {
		out.MaxBackoff = 5 * time.Second
	}
	if out.Multiplier < 1.0 {
		out.Multiplier = 2.0
	}
	if out.Sleep == nil {
		out.Sleep = sleepContext
	}
	return out
}

func (p RetryPolicy) backoff(attempt int, retryAfter time.Duration) time.Duration {
	delay := time.Duration(float64(p.InitialBackoff) * math.Pow(p.Multiplier, float64(attempt-1)))
	if retryAfter > delay {
		delay = retryAfter
	}
	if delay > p.MaxBackoff {
		delay = p.MaxBackoff
	}
	if !p.DisableJitter && delay > 0 {
		// +/- 25% jitter
		factor := 0.75 + rand.Float64()*0.5
		delay = time.Duration(float64(delay) * factor)
		if delay > p.MaxBackoff {
			delay = p.MaxBackoff
		}
	}
	return delay
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Destinations configures the outbound alert channels.
type Destinations struct {
	DiscordWebhookURL   string
	DiscordUsername     string
	DiscordAvatarURL    string
	CustomWebhookURL    string
	CustomWebhookSecret string
	EmailRecipients     []string
	TelegramBotToken    string
	TelegramChatID      string
}

// DispatcherOptions configures a multi-channel alert Dispatcher.
type DispatcherOptions struct {
	Destinations Destinations
	EmailSender  EmailSender
	DedupStore   DedupStore
	DedupeTTL    time.Duration
	// ReleaseDedupeOnTotalFailure releases the dedupe key when every attempted
	// channel fails so a subsequent retry can re-attempt delivery (default: true).
	ReleaseDedupeOnTotalFailure *bool
	// SkipEmailOnInfo suppresses email delivery for SeverityInfo alerts (default: false).
	SkipEmailOnInfo bool
	// RequestTimeout is the per-attempt HTTP timeout (default: 5s).
	RequestTimeout time.Duration
	Retry          RetryPolicy
	HTTPClient     *http.Client
	// TelegramBaseURL overrides https://api.telegram.org (useful for tests).
	TelegramBaseURL string
	// Now overrides the clock (useful for tests).
	Now func() time.Time
}

// Dispatcher routes dispute and refund alerts across configured channels with
// atomic deduplication, HMAC-SHA256 signing, exponential backoff retries, and
// per-channel partial failure reporting.
type Dispatcher struct {
	opts DispatcherOptions
}

// NewDispatcher constructs a Dispatcher with sane defaults.
func NewDispatcher(opts DispatcherOptions) *Dispatcher {
	if opts.DedupStore == nil {
		opts.DedupStore = NewMemoryDedupStore()
	}
	if opts.DedupeTTL <= 0 {
		opts.DedupeTTL = DefaultDedupeTTL
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 5 * time.Second
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: opts.RequestTimeout + time.Second}
	}
	if opts.TelegramBaseURL == "" {
		opts.TelegramBaseURL = "https://api.telegram.org"
	}
	opts.Retry = opts.Retry.normalized()
	return &Dispatcher{opts: opts}
}

func (d *Dispatcher) now() time.Time {
	if d.opts.Now != nil {
		return d.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *Dispatcher) releaseOnTotalFailure() bool {
	if d.opts.ReleaseDedupeOnTotalFailure == nil {
		return true
	}
	return *d.opts.ReleaseDedupeOnTotalFailure
}

// Dispatch builds the alert payload, enforces atomic deduplication, and sends
// concurrently to all configured channels. It returns a full DispatchReport
// alongside a non-nil error if deduplication fails or any channel fails.
func (d *Dispatcher) Dispatch(ctx context.Context, alert Alert) (DispatchReport, error) {
	return d.DispatchWithDestinations(ctx, alert, d.opts.Destinations)
}

// DispatchWithDestinations dispatches an alert using per-call destination
// overrides (falling back to dispatcher defaults for empty fields is up to the caller).
func (d *Dispatcher) DispatchWithDestinations(ctx context.Context, alert Alert, dest Destinations) (DispatchReport, error) {
	now := d.now()
	payload := BuildPayload(alert, now)

	claimed, err := d.opts.DedupStore.Claim(ctx, payload.DedupeKey, d.opts.DedupeTTL)
	if err != nil {
		return DispatchReport{Payload: payload}, fmt.Errorf("disputealerts: dedupe claim failed: %w", err)
	}
	if !claimed {
		return DispatchReport{
			Payload:      payload,
			Deduplicated: true,
			Results: []ChannelResult{
				{Channel: ChannelDiscord, Status: StatusDeduplicated},
				{Channel: ChannelCustomWebhook, Status: StatusDeduplicated},
				{Channel: ChannelEmail, Status: StatusDeduplicated},
				{Channel: ChannelTelegram, Status: StatusDeduplicated},
			},
		}, nil
	}

	results := make([]ChannelResult, 4)
	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		results[0] = d.dispatchDiscord(ctx, dest, payload)
	}()

	go func() {
		defer wg.Done()
		results[1] = d.dispatchCustomWebhook(ctx, dest, alert, payload, now)
	}()

	go func() {
		defer wg.Done()
		results[2] = d.dispatchEmail(ctx, dest, alert, payload)
	}()

	go func() {
		defer wg.Done()
		results[3] = d.dispatchTelegram(ctx, dest, payload)
	}()

	wg.Wait()

	report := DispatchReport{
		Payload: payload,
		Results: results,
	}

	if report.AllEnabledFailed() && d.releaseOnTotalFailure() {
		_ = d.opts.DedupStore.Release(ctx, payload.DedupeKey)
	}

	return report, report.Err()
}

type discordWebhookBody struct {
	Username  string         `json:"username,omitempty"`
	AvatarURL string         `json:"avatar_url,omitempty"`
	Content   string         `json:"content,omitempty"`
	Embeds    []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	URL         string              `json:"url,omitempty"`
	Color       int                 `json:"color"`
	Fields      []discordEmbedField `json:"fields,omitempty"`
	Timestamp   string              `json:"timestamp,omitempty"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

// BuildDiscordWebhookBody constructs a rich Discord webhook payload with
// severity-coded embed color and structured fields.
func BuildDiscordWebhookBody(payload Payload, username, avatarURL string) map[string]any {
	embedFields := make([]discordEmbedField, 0, len(payload.Fields))
	for _, f := range payload.Fields {
		if f.Name == "" || f.Value == "" {
			continue
		}
		embedFields = append(embedFields, discordEmbedField{
			Name:   truncateStr(f.Name, 256),
			Value:  truncateStr(f.Value, 1024),
			Inline: f.Inline,
		})
	}
	desc := ""
	if payload.Severity == SeverityUrgent {
		desc = "Action Required: Review and submit dispute evidence immediately before the deadline to avoid automatic chargeback loss."
	}
	embed := discordEmbed{
		Title:       truncateStr(payload.Headline, 256),
		Description: desc,
		URL:         payload.DashboardURL,
		Color:       payload.Severity.DiscordColor(),
		Fields:      embedFields,
		Timestamp:   payload.Timestamp,
		Footer: &discordEmbedFooter{
			Text: fmt.Sprintf("Severity: %s · Key: %s", strings.ToUpper(string(payload.Severity)), truncateStr(payload.DedupeKey, 128)),
		},
	}
	body := map[string]any{
		"content": truncateStr(payload.Subject, 2000),
		"embeds":  []discordEmbed{embed},
	}
	if u := strings.TrimSpace(username); u != "" {
		body["username"] = u
	}
	if a := strings.TrimSpace(avatarURL); a != "" {
		body["avatar_url"] = a
	}
	return body
}

func (d *Dispatcher) dispatchDiscord(ctx context.Context, dest Destinations, payload Payload) ChannelResult {
	target := strings.TrimSpace(dest.DiscordWebhookURL)
	if target == "" {
		return ChannelResult{Channel: ChannelDiscord, Status: StatusSkipped}
	}
	body := BuildDiscordWebhookBody(payload, dest.DiscordUsername, dest.DiscordAvatarURL)
	return d.postJSONWithRetry(ctx, ChannelDiscord, target, body, nil)
}

func (d *Dispatcher) dispatchCustomWebhook(ctx context.Context, dest Destinations, alert Alert, payload Payload, now time.Time) ChannelResult {
	target := strings.TrimSpace(dest.CustomWebhookURL)
	if target == "" {
		return ChannelResult{Channel: ChannelCustomWebhook, Status: StatusSkipped}
	}
	alertType := "refund_alert"
	priority := "normal"
	switch payload.Severity {
	case SeverityUrgent:
		alertType = "dispute_alert"
		priority = "high"
	case SeverityInfo:
		alertType = "dispute_update"
		priority = "low"
	}
	body := map[string]any{
		"type":         alertType,
		"severity":     string(payload.Severity),
		"priority":     priority,
		"subject":      payload.Subject,
		"headline":     payload.Headline,
		"text":         payload.Text,
		"dashboardUrl": payload.DashboardURL,
		"dedupeKey":    payload.DedupeKey,
		"fields":       payload.Fields,
		"alert":        alert,
		"sentAt":       now.Format(time.RFC3339Nano),
	}
	secret := strings.TrimSpace(dest.CustomWebhookSecret)
	signHeaders := func(rawBody []byte) http.Header {
		h := http.Header{}
		h.Set(HeaderWebhookID, payload.DedupeKey)
		if secret != "" {
			ts := d.now().Unix()
			h.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts, 10))
			h.Set(HeaderWebhookSignature, SignWebhook(secret, ts, rawBody))
		}
		return h
	}
	return d.postJSONWithRetry(ctx, ChannelCustomWebhook, target, body, signHeaders)
}

func (d *Dispatcher) dispatchTelegram(ctx context.Context, dest Destinations, payload Payload) ChannelResult {
	tok := strings.TrimSpace(dest.TelegramBotToken)
	chat := strings.TrimSpace(dest.TelegramChatID)
	if tok == "" || chat == "" {
		return ChannelResult{Channel: ChannelTelegram, Status: StatusSkipped}
	}
	base := strings.TrimRight(d.opts.TelegramBaseURL, "/")
	target := fmt.Sprintf("%s/bot%s/sendMessage", base, tok)
	body := map[string]any{
		"chat_id":                  chat,
		"text":                     payload.Text,
		"disable_web_page_preview": true,
	}
	return d.postJSONWithRetry(ctx, ChannelTelegram, target, body, nil)
}

func (d *Dispatcher) dispatchEmail(ctx context.Context, dest Destinations, alert Alert, payload Payload) ChannelResult {
	if alert.SkipEmail || (d.opts.SkipEmailOnInfo && payload.Severity == SeverityInfo) {
		return ChannelResult{Channel: ChannelEmail, Status: StatusSkipped}
	}
	recipients := NormalizeRecipients(dest.EmailRecipients)
	if len(recipients) == 0 || d.opts.EmailSender == nil {
		return ChannelResult{Channel: ChannelEmail, Status: StatusSkipped}
	}

	msg := EmailMessage{
		To:             recipients,
		Subject:        payload.Subject,
		Text:           payload.Text,
		HTML:           payload.HTML,
		IdempotencyKey: payload.DedupeKey,
	}

	policy := d.opts.Retry
	var lastErr error
	attempts := 0
	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		attempts = attempt
		err := d.opts.EmailSender.Send(ctx, msg)
		if err == nil {
			return ChannelResult{
				Channel:  ChannelEmail,
				Status:   StatusSent,
				Attempts: attempts,
			}
		}
		lastErr = err
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			break
		}
		if attempt < policy.MaxAttempts {
			if sleepErr := policy.Sleep(ctx, policy.backoff(attempt, 0)); sleepErr != nil {
				lastErr = sleepErr
				break
			}
		}
	}
	return ChannelResult{
		Channel:  ChannelEmail,
		Status:   StatusFailed,
		Attempts: attempts,
		Error:    lastErr.Error(),
	}
}

func (d *Dispatcher) postJSONWithRetry(
	ctx context.Context,
	channel string,
	targetURL string,
	body any,
	extraHeaders func(rawBody []byte) http.Header,
) ChannelResult {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return ChannelResult{Channel: channel, Status: StatusFailed, Attempts: 1, Error: err.Error()}
	}

	policy := d.opts.Retry
	var lastErr error
	var lastStatus int
	attempts := 0

	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		attempts = attempt
		reqCtx, cancel := context.WithTimeout(ctx, d.opts.RequestTimeout)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(rawBody))
		if reqErr != nil {
			cancel()
			return ChannelResult{Channel: channel, Status: StatusFailed, Attempts: attempts, Error: reqErr.Error()}
		}
		req.Header.Set("Content-Type", "application/json")
		if extraHeaders != nil {
			for k, vals := range extraHeaders(rawBody) {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
		}

		resp, doErr := d.opts.HTTPClient.Do(req)
		if doErr != nil {
			cancel()
			lastErr = doErr
			lastStatus = 0
			if ctx.Err() != nil {
				break
			}
			if attempt < policy.MaxAttempts {
				if sleepErr := policy.Sleep(ctx, policy.backoff(attempt, 0)); sleepErr != nil {
					lastErr = sleepErr
					break
				}
			}
			continue
		}

		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()

		lastStatus = resp.StatusCode
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return ChannelResult{
				Channel:    channel,
				Status:     StatusSent,
				Attempts:   attempts,
				StatusCode: resp.StatusCode,
			}
		}

		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		if !isRetryableStatus(resp.StatusCode) {
			break
		}
		if attempt < policy.MaxAttempts {
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), d.now())
			if sleepErr := policy.Sleep(ctx, policy.backoff(attempt, retryAfter)); sleepErr != nil {
				lastErr = sleepErr
				break
			}
		}
	}

	errMsg := "request failed"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return ChannelResult{
		Channel:    channel,
		Status:     StatusFailed,
		Attempts:   attempts,
		StatusCode: lastStatus,
		Error:      errMsg,
	}
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout || code >= 500
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// NormalizeRecipients lowercases, trims, and deduplicates email addresses while
// preserving first-seen order.
func NormalizeRecipients(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		for _, part := range strings.Split(r, ",") {
			em := strings.ToLower(strings.TrimSpace(part))
			if em == "" {
				continue
			}
			if _, dup := seen[em]; dup {
				continue
			}
			seen[em] = struct{}{}
			out = append(out, em)
		}
	}
	return out
}

func truncateStr(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}
