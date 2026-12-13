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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	discordMaxContent     = 2000
	discordMaxEmbedTotal  = 6000
	discordMaxEmbedTitle  = 256
	discordMaxEmbedDesc   = 4096
	discordMaxEmbedFields = 25
	discordMaxFieldName   = 256
	discordMaxFieldValue  = 1024
	discordMaxFooterText  = 2048
	telegramMaxMessageLen = 4096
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
	delay := p.InitialBackoff
	if attempt > 1 {
		scaled := float64(p.InitialBackoff) * math.Pow(p.Multiplier, float64(attempt-1))
		if math.IsInf(scaled, 0) || math.IsNaN(scaled) || scaled >= float64(p.MaxBackoff) {
			delay = p.MaxBackoff
		} else {
			delay = time.Duration(scaled)
		}
	}
	if delay > p.MaxBackoff {
		delay = p.MaxBackoff
	}
	if !p.DisableJitter && delay > 0 {
		// +/- 25% jitter on the client-computed backoff
		factor := 0.75 + rand.Float64()*0.5
		delay = time.Duration(float64(delay) * factor)
		if delay > p.MaxBackoff {
			delay = p.MaxBackoff
		}
	}
	// Honor server Retry-After as a strict lower bound (never cap or jitter below it).
	if retryAfter > delay {
		delay = retryAfter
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
	// EmailAttemptTimeout is the per-attempt timeout for EmailSender.Send
	// (defaults to RequestTimeout when <= 0).
	EmailAttemptTimeout time.Duration
	Retry               RetryPolicy
	HTTPClient          *http.Client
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

func cloneBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	val := *v
	return &val
}

func noRedirectPolicy(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewDispatcher constructs a Dispatcher with sane defaults.
func NewDispatcher(opts DispatcherOptions) *Dispatcher {
	opts.Destinations.EmailRecipients = slices.Clone(opts.Destinations.EmailRecipients)
	opts.ReleaseDedupeOnTotalFailure = cloneBool(opts.ReleaseDedupeOnTotalFailure)

	if opts.DedupStore == nil {
		opts.DedupStore = NewMemoryDedupStore()
	}
	if opts.DedupeTTL <= 0 {
		opts.DedupeTTL = DefaultDedupeTTL
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 5 * time.Second
	}
	if opts.EmailAttemptTimeout <= 0 {
		opts.EmailAttemptTimeout = opts.RequestTimeout
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{
			Timeout:       opts.RequestTimeout + time.Second,
			CheckRedirect: noRedirectPolicy,
		}
	} else {
		// Copy the client struct so we never mutate a caller-owned *http.Client
		// while ensuring redirects are rejected by default for webhook POSTs.
		clientCopy := *opts.HTTPClient
		if clientCopy.CheckRedirect == nil {
			clientCopy.CheckRedirect = noRedirectPolicy
		}
		opts.HTTPClient = &clientCopy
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

func (d *Dispatcher) hasEligibleChannel(dest Destinations, alert Alert, payload Payload) bool {
	if strings.TrimSpace(dest.DiscordWebhookURL) != "" {
		return true
	}
	if strings.TrimSpace(dest.CustomWebhookURL) != "" {
		return true
	}
	if strings.TrimSpace(dest.TelegramBotToken) != "" && strings.TrimSpace(dest.TelegramChatID) != "" {
		return true
	}
	if !alert.SkipEmail &&
		!(d.opts.SkipEmailOnInfo && payload.Severity == SeverityInfo) &&
		d.opts.EmailSender != nil &&
		len(NormalizeRecipients(dest.EmailRecipients)) > 0 {
		return true
	}
	return false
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
	if ctx == nil {
		ctx = context.Background()
	}
	now := d.now()
	payload := BuildPayload(alert, now)

	// Do not consume a deduplication key when no channel is eligible to send.
	if !d.hasEligibleChannel(dest, alert, payload) {
		return DispatchReport{
			Payload: payload,
			Results: []ChannelResult{
				{Channel: ChannelDiscord, Status: StatusSkipped},
				{Channel: ChannelCustomWebhook, Status: StatusSkipped},
				{Channel: ChannelEmail, Status: StatusSkipped},
				{Channel: ChannelTelegram, Status: StatusSkipped},
			},
		}, nil
	}

	// Do not claim a deduplication key or start deliveries on an already canceled context.
	if err := ctx.Err(); err != nil {
		return DispatchReport{Payload: payload}, err
	}

	var claimToken string
	tokenStore, hasTokenStore := d.opts.DedupStore.(TokenDedupStore)
	if payload.DedupeKey != "" {
		var claimed bool
		var err error
		if hasTokenStore {
			claimToken, claimed, err = tokenStore.ClaimWithToken(ctx, payload.DedupeKey, d.opts.DedupeTTL)
		} else {
			claimed, err = d.opts.DedupStore.Claim(ctx, payload.DedupeKey, d.opts.DedupeTTL)
		}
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

	dispatchErr := report.Err()
	if payload.DedupeKey != "" && report.AllEnabledFailed() && d.releaseOnTotalFailure() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()

		var relErr error
		if hasTokenStore {
			relErr = tokenStore.ReleaseWithToken(cleanupCtx, payload.DedupeKey, claimToken)
		} else {
			relErr = d.opts.DedupStore.Release(cleanupCtx, payload.DedupeKey)
		}
		if relErr != nil {
			dispatchErr = errors.Join(dispatchErr, fmt.Errorf("disputealerts: dedupe release failed: %w", relErr))
		}
	}

	return report, dispatchErr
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

func isEssentialFieldName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "dispute id", "order id", "alert id", "amount", "status", "evidence due by", "product":
		return true
	default:
		return false
	}
}

// BuildDiscordWebhookBody constructs a rich Discord webhook payload with
// severity-coded embed color, structured fields, and full enforcement of
// Discord's individual and aggregate (6,000-character) embed limits.
func BuildDiscordWebhookBody(payload Payload, username, avatarURL string) map[string]any {
	remaining := discordMaxEmbedTotal

	title := truncateUTF16(payload.Headline, min(discordMaxEmbedTitle, remaining))
	remaining -= utf16Len(title)

	rawFooter := fmt.Sprintf("Severity: %s", strings.ToUpper(string(payload.Severity)))
	if payload.DedupeKey != "" {
		rawFooter = fmt.Sprintf("Severity: %s · Key: %s", strings.ToUpper(string(payload.Severity)), truncateUTF16(payload.DedupeKey, 128))
	}
	footerText := truncateUTF16(rawFooter, min(discordMaxFooterText, remaining))
	remaining -= utf16Len(footerText)

	desc := ""
	if payload.ActionRequired != "" && remaining > 0 {
		desc = truncateUTF16(payload.ActionRequired, min(discordMaxEmbedDesc, remaining))
		remaining -= utf16Len(desc)
	}

	// Collect up to 25 valid fields with individual Discord field limits applied.
	candidates := make([]discordEmbedField, 0, min(len(payload.Fields), discordMaxEmbedFields))
	totalFieldUnits := 0
	for _, f := range payload.Fields {
		if len(candidates) >= discordMaxEmbedFields {
			break
		}
		if f.Name == "" || f.Value == "" {
			continue
		}
		name := truncateUTF16(f.Name, discordMaxFieldName)
		val := truncateUTF16(f.Value, discordMaxFieldValue)
		candidates = append(candidates, discordEmbedField{
			Name:   name,
			Value:  val,
			Inline: f.Inline,
		})
		totalFieldUnits += utf16Len(name) + utf16Len(val)
	}

	// If aggregate embed units exceed remaining budget, trim verbose fields while
	// preserving essential dispute identifiers and deadlines preferentially.
	if totalFieldUnits > remaining && len(candidates) > 0 && remaining > 0 {
		totalNameUnits := 0
		for _, c := range candidates {
			totalNameUnits += utf16Len(c.Name)
		}
		valBudget := remaining - totalNameUnits
		if valBudget > 0 {
			valCaps := make([]int, len(candidates))
			for i, c := range candidates {
				valCaps[i] = utf16Len(c.Value)
			}

			// First allocate budget to essential fields, then non-essential fields.
			essentialIdx := make([]int, 0, len(candidates))
			otherIdx := make([]int, 0, len(candidates))
			for i, c := range candidates {
				if isEssentialFieldName(c.Name) {
					essentialIdx = append(essentialIdx, i)
				} else {
					otherIdx = append(otherIdx, i)
				}
			}

			allocate := func(indices []int, budget int) int {
				if len(indices) == 0 || budget <= 0 {
					for _, idx := range indices {
						valCaps[idx] = 0
					}
					return budget
				}
				// Sort indices by current value length ascending for water-filling.
				sorted := slices.Clone(indices)
				slices.SortFunc(sorted, func(a, b int) int {
					return valCaps[a] - valCaps[b]
				})
				rem := budget
				for pos, idx := range sorted {
					left := len(sorted) - pos
					share := rem / left
					if valCaps[idx] <= share {
						rem -= valCaps[idx]
					} else {
						valCaps[idx] = share
						rem -= share
					}
				}
				return rem
			}

			// Reserve at least 16 units per non-essential field when possible if essential fields are very long.
			reserveOther := min(len(otherIdx)*16, valBudget/4)
			essBudget := valBudget - reserveOther
			leftover := allocate(essentialIdx, essBudget)
			allocate(otherIdx, reserveOther+leftover)

			for i := range candidates {
				if valCaps[i] > 0 && valCaps[i] < utf16Len(candidates[i].Value) {
					candidates[i].Value = truncateUTF16(candidates[i].Value, valCaps[i])
				} else if valCaps[i] <= 0 {
					candidates[i].Value = ""
				}
			}
		}
	}

	embedFields := make([]discordEmbedField, 0, len(candidates))
	for _, c := range candidates {
		if remaining <= 0 {
			break
		}
		if c.Value == "" {
			continue
		}
		nameLen := utf16Len(c.Name)
		if nameLen+1 > remaining {
			continue
		}
		maxVal := min(discordMaxFieldValue, remaining-nameLen)
		val := truncateUTF16(c.Value, maxVal)
		if val == "" {
			continue
		}
		embedFields = append(embedFields, discordEmbedField{
			Name:   c.Name,
			Value:  val,
			Inline: c.Inline,
		})
		remaining -= nameLen + utf16Len(val)
	}

	embed := discordEmbed{
		Title:       title,
		Description: desc,
		URL:         payload.DashboardURL,
		Color:       payload.Severity.DiscordColor(),
		Fields:      embedFields,
		Timestamp:   payload.Timestamp,
		Footer: &discordEmbedFooter{
			Text: footerText,
		},
	}
	body := map[string]any{
		"content": truncateUTF16(payload.Subject, discordMaxContent),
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

func customWebhookAlertType(alert Alert) string {
	cat := classifyEvent(alert)
	switch cat {
	case categoryDispute:
		if isClosedDispute(alert) {
			return "dispute_update"
		}
		return "dispute_alert"
	case categoryHighRisk:
		return "high_risk_alert"
	case categoryRefund:
		return "refund_alert"
	default:
		return "billing_alert"
	}
}

func customWebhookPriority(sev Severity) string {
	switch sev {
	case SeverityUrgent:
		return "high"
	case SeverityInfo:
		return "low"
	default:
		return "normal"
	}
}

func (d *Dispatcher) dispatchCustomWebhook(ctx context.Context, dest Destinations, alert Alert, payload Payload, now time.Time) ChannelResult {
	target := strings.TrimSpace(dest.CustomWebhookURL)
	if target == "" {
		return ChannelResult{Channel: ChannelCustomWebhook, Status: StatusSkipped}
	}
	alertType := customWebhookAlertType(alert)
	priority := customWebhookPriority(payload.Severity)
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
		if payload.DedupeKey != "" {
			h.Set(HeaderWebhookID, payload.DedupeKey)
		}
		if secret != "" {
			ts := d.now().Unix()
			h.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts, 10))
			h.Set(HeaderWebhookSignature, SignWebhook(secret, ts, rawBody))
		}
		return h
	}
	return d.postJSONWithRetry(ctx, ChannelCustomWebhook, target, body, signHeaders)
}

func formatTelegramText(payload Payload) string {
	if utf16Len(payload.Text) <= telegramMaxMessageLen {
		return payload.Text
	}

	// Build a compact single-message summary retaining headline, essential fields,
	// timestamp, dashboard link, and action instruction within 4,096 UTF-16 units.
	header := truncateUTF16(payload.Headline, 256)
	tail := make([]string, 0, 3)
	if payload.Timestamp != "" {
		tail = append(tail, "Timestamp: "+payload.Timestamp)
	}
	if payload.DashboardURL != "" {
		tail = append(tail, "Dashboard: "+truncateUTF16(payload.DashboardURL, 512))
	}
	if payload.ActionRequired != "" {
		tail = append(tail, truncateUTF16(payload.ActionRequired, 512))
	}

	fixedUnits := utf16Len(header)
	for _, line := range tail {
		fixedUnits += 1 + utf16Len(line) // newline + line
	}
	remaining := telegramMaxMessageLen - fixedUnits
	if remaining < 0 {
		remaining = 0
	}

	// Prioritize essential fields first, then remaining fields, preserving relative order.
	essentialLines := make([]string, 0, len(payload.Fields))
	otherLines := make([]string, 0, len(payload.Fields))
	for _, f := range payload.Fields {
		if f.Name == "" || f.Value == "" {
			continue
		}
		line := f.Name + ": " + f.Value
		if isEssentialFieldName(f.Name) {
			essentialLines = append(essentialLines, line)
		} else {
			otherLines = append(otherLines, line)
		}
	}

	fieldLines := make([]string, 0, len(essentialLines)+len(otherLines))
	appendFit := func(lines []string, maxLineUnits int) {
		for _, line := range lines {
			if remaining <= 2 {
				break
			}
			avail := min(maxLineUnits, remaining-1)
			clipped := truncateUTF16(line, avail)
			if clipped == "" {
				continue
			}
			fieldLines = append(fieldLines, clipped)
			remaining -= 1 + utf16Len(clipped)
		}
	}

	appendFit(essentialLines, 256)
	appendFit(otherLines, 200)

	all := make([]string, 0, 1+len(fieldLines)+len(tail))
	all = append(all, header)
	all = append(all, fieldLines...)
	all = append(all, tail...)
	return truncateUTF16(strings.Join(all, "\n"), telegramMaxMessageLen)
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
		"text":                     formatTelegramText(payload),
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

	emailTimeout := d.opts.EmailAttemptTimeout
	if emailTimeout <= 0 {
		emailTimeout = d.opts.RequestTimeout
	}

	policy := d.opts.Retry
	var lastErr error
	attempts := 0
	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		attempts = attempt
		attemptCtx, cancel := context.WithTimeout(ctx, emailTimeout)
		err := d.opts.EmailSender.Send(attemptCtx, msg)
		cancel()
		if err == nil {
			return ChannelResult{
				Channel:  ChannelEmail,
				Status:   StatusSent,
				Attempts: attempts,
			}
		}
		lastErr = err
		// Stop immediately if the parent dispatch context was canceled or expired;
		// a per-attempt timeout while ctx is still alive remains retryable.
		if ctx.Err() != nil {
			break
		}
		if attempt < policy.MaxAttempts {
			if sleepErr := policy.Sleep(ctx, policy.backoff(attempt, 0)); sleepErr != nil {
				lastErr = sleepErr
				break
			}
		}
	}
	errMsg := "email delivery failed"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return ChannelResult{
		Channel:  ChannelEmail,
		Status:   StatusFailed,
		Attempts: attempts,
		Error:    errMsg,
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
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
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
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	return string(r[:max-3]) + "..."
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

func truncateUTF16(s string, maxUnits int) string {
	if maxUnits <= 0 {
		return ""
	}
	if utf16Len(s) <= maxUnits {
		return s
	}
	ellipsis := "..."
	target := maxUnits
	if maxUnits > 3 {
		target = maxUnits - 3
	} else {
		ellipsis = ""
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		rl := utf16.RuneLen(r)
		if used+rl > target {
			break
		}
		b.WriteRune(r)
		used += rl
	}
	if ellipsis != "" {
		b.WriteString(ellipsis)
	}
	return b.String()
}
