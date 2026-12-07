// Package disputealerts provides a multi-channel urgent chargeback, dispute,
// high-risk transaction, and refund alert dispatcher with pluggable email
// delivery, formatted Discord embeds, HMAC-SHA256 signed custom webhooks,
// exponential backoff retries, per-channel partial failure reporting, atomic
// deduplication, and Laravel for Go package integration.
package disputealerts

import (
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
)

// Severity classifies the urgency of a billing dispute or refund alert.
type Severity string

const (
	// SeverityInfo is used for non-urgent updates such as closed disputes.
	SeverityInfo Severity = "info"
	// SeverityWarning is used for refunds or moderate billing alerts.
	SeverityWarning Severity = "warning"
	// SeverityUrgent is used for open chargebacks, disputes, and high-risk alerts.
	SeverityUrgent Severity = "urgent"
)

// DiscordColor returns a Discord embed decimal RGB color matching severity.
func (s Severity) DiscordColor() int {
	switch s {
	case SeverityUrgent:
		return 0xED4245 // crimson red
	case SeverityWarning:
		return 0xF59E0B // amber warning
	default:
		return 0x3B82F6 // calm info blue
	}
}

// ChannelStatus represents the delivery outcome of a single alert channel.
type ChannelStatus string

const (
	StatusSent         ChannelStatus = "sent"
	StatusSkipped      ChannelStatus = "skipped"
	StatusFailed       ChannelStatus = "failed"
	StatusDeduplicated ChannelStatus = "deduplicated"
)

// Channel names reported in ChannelResult.
const (
	ChannelEmail         = "email"
	ChannelDiscord       = "discord"
	ChannelCustomWebhook = "custom_webhook"
	ChannelTelegram      = "telegram"
)

// Field is a structured key/value pair included in formatted text, HTML, and
// Discord webhook embeds.
type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// Alert is a provider-agnostic billing dispute, chargeback, high-risk, or
// refund event ready for multi-channel dispatch.
type Alert struct {
	// Provider identifies the payment provider (e.g. "polar", "paddle", "stripe").
	Provider string `json:"provider,omitempty"`
	// EventType is the raw provider event name (e.g. "dispute.created", "order.refunded",
	// "payment_dispute_created", "payment_dispute_closed", "high_risk_transaction_created").
	EventType string `json:"eventType"`
	// Severity overrides automatic severity inference when non-empty.
	Severity Severity `json:"severity,omitempty"`

	ObjectID       string `json:"objectId,omitempty"`
	OrderID        string `json:"orderId,omitempty"`
	DisputeID      string `json:"disputeId,omitempty"`
	AlertID        string `json:"alertId,omitempty"`
	CheckoutID     string `json:"checkoutId,omitempty"`
	SubscriptionID string `json:"subscriptionId,omitempty"`

	CustomerID    string `json:"customerId,omitempty"`
	CustomerEmail string `json:"customerEmail,omitempty"`
	CustomerName  string `json:"customerName,omitempty"`

	ProductID   string `json:"productId,omitempty"`
	ProductName string `json:"productName,omitempty"`
	ProjectName string `json:"projectName,omitempty"`

	// AmountCents is the integer amount in minor currency units (e.g. 4900 for 49.00).
	AmountCents *int64 `json:"amountCents,omitempty"`
	// AmountFormatted allows providers that supply pre-formatted decimal amounts (e.g. Paddle "79.00").
	AmountFormatted string `json:"amountFormatted,omitempty"`
	Currency        string `json:"currency,omitempty"`
	Fee             string `json:"fee,omitempty"`

	Reason        string `json:"reason,omitempty"`
	Status        string `json:"status,omitempty"`
	RiskScore     string `json:"riskScore,omitempty"`
	EvidenceDueBy string `json:"evidenceDueBy,omitempty"`

	Timestamp    time.Time `json:"timestamp,omitempty"`
	DashboardURL string    `json:"dashboardUrl,omitempty"`

	// DedupeKey overrides the automatically computed deduplication key.
	DedupeKey string `json:"dedupeKey,omitempty"`
	// SkipEmail suppresses email delivery for this specific alert (e.g. closed disputes).
	SkipEmail bool `json:"skipEmail,omitempty"`
	// Metadata carries arbitrary caller-defined context forwarded to custom webhooks.
	Metadata map[string]any `json:"metadata,omitempty"`
}

// Payload is the rendered, channel-ready representation of an Alert.
type Payload struct {
	Severity     Severity `json:"severity"`
	Subject      string   `json:"subject"`
	Headline     string   `json:"headline"`
	Text         string   `json:"text"`
	HTML         string   `json:"html"`
	DashboardURL string   `json:"dashboardUrl,omitempty"`
	DedupeKey    string   `json:"dedupeKey"`
	Fields       []Field  `json:"fields"`
	Timestamp    string   `json:"timestamp"`
}

// ChannelResult describes the dispatch outcome for a single channel.
type ChannelResult struct {
	Channel    string        `json:"channel"`
	Status     ChannelStatus `json:"status"`
	Attempts   int           `json:"attempts,omitempty"`
	StatusCode int           `json:"statusCode,omitempty"`
	Error      string        `json:"error,omitempty"`
}

// DispatchReport aggregates the rendered payload and per-channel results.
type DispatchReport struct {
	Payload      Payload         `json:"payload"`
	Deduplicated bool            `json:"deduplicated"`
	Results      []ChannelResult `json:"results"`
}

// AnyFailed reports whether at least one channel failed to deliver.
func (r DispatchReport) AnyFailed() bool {
	for _, res := range r.Results {
		if res.Status == StatusFailed {
			return true
		}
	}
	return false
}

// SentCount returns how many channels successfully delivered the alert.
func (r DispatchReport) SentCount() int {
	n := 0
	for _, res := range r.Results {
		if res.Status == StatusSent {
			n++
		}
	}
	return n
}

// FailedChannels returns only the channels that ended in StatusFailed.
func (r DispatchReport) FailedChannels() []ChannelResult {
	var failed []ChannelResult
	for _, res := range r.Results {
		if res.Status == StatusFailed {
			failed = append(failed, res)
		}
	}
	return failed
}

// AllEnabledFailed reports whether at least one channel was attempted and
// every attempted channel failed (zero channels succeeded).
func (r DispatchReport) AllEnabledFailed() bool {
	failed := 0
	sent := 0
	for _, res := range r.Results {
		switch res.Status {
		case StatusFailed:
			failed++
		case StatusSent:
			sent++
		}
	}
	return failed > 0 && sent == 0
}

// Err returns a *PartialFailureError if one or more channels failed, or nil if
// all attempted channels succeeded or the alert was deduplicated/skipped.
func (r DispatchReport) Err() error {
	failed := r.FailedChannels()
	if len(failed) == 0 {
		return nil
	}
	return &PartialFailureError{
		DedupeKey: r.Payload.DedupeKey,
		Sent:      r.SentCount(),
		Failures:  failed,
	}
}

// PartialFailureError reports per-channel failures without hiding successful deliveries.
type PartialFailureError struct {
	DedupeKey string
	Sent      int
	Failures  []ChannelResult
}

func (e *PartialFailureError) Error() string {
	parts := make([]string, 0, len(e.Failures))
	for _, f := range e.Failures {
		parts = append(parts, fmt.Sprintf("%s: %s", f.Channel, f.Error))
	}
	return fmt.Sprintf("disputealerts: %d channel(s) failed (%d sent) for %s: %s",
		len(e.Failures), e.Sent, e.DedupeKey, strings.Join(parts, "; "))
}

// BuildPolarDashboardURL returns a deep link to a Polar dispute or order.
func BuildPolarDashboardURL(orderID, disputeID string) string {
	if d := strings.TrimSpace(disputeID); d != "" {
		return "https://polar.sh/dashboard?dispute=" + url.QueryEscape(d)
	}
	if o := strings.TrimSpace(orderID); o != "" {
		return "https://polar.sh/dashboard?order=" + url.QueryEscape(o)
	}
	return "https://polar.sh/dashboard"
}

// PolarInput models Polar order refund and dispute webhook fields.
type PolarInput struct {
	EventType     string `json:"eventType"` // "order.refunded" | "dispute.created" | "dispute.updated"
	ObjectID      string `json:"objectId"`
	OrderID       string `json:"orderId,omitempty"`
	DisputeID     string `json:"disputeId,omitempty"`
	CustomerEmail string `json:"customerEmail,omitempty"`
	CustomerName  string `json:"customerName,omitempty"`
	ProductID     string `json:"productId,omitempty"`
	ProductName   string `json:"productName,omitempty"`
	ProjectName   string `json:"projectName,omitempty"`
	AmountCents   *int64 `json:"amountCents,omitempty"`
	Currency      string `json:"currency,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Status        string `json:"status,omitempty"`
	EvidenceDueBy string `json:"evidenceDueBy,omitempty"`
	Timestamp     time.Time
	DashboardURL  string `json:"dashboardUrl,omitempty"`
}

// FromPolar converts a PolarInput into a normalized Alert.
func FromPolar(in PolarInput) Alert {
	dashURL := firstNonEmpty(in.DashboardURL, BuildPolarDashboardURL(in.OrderID, in.DisputeID))
	return Alert{
		Provider:      "polar",
		EventType:     strings.TrimSpace(in.EventType),
		ObjectID:      strings.TrimSpace(in.ObjectID),
		OrderID:       strings.TrimSpace(in.OrderID),
		DisputeID:     strings.TrimSpace(in.DisputeID),
		CustomerEmail: strings.TrimSpace(in.CustomerEmail),
		CustomerName:  strings.TrimSpace(in.CustomerName),
		ProductID:     strings.TrimSpace(in.ProductID),
		ProductName:   strings.TrimSpace(in.ProductName),
		ProjectName:   strings.TrimSpace(in.ProjectName),
		AmountCents:   in.AmountCents,
		Currency:      strings.TrimSpace(in.Currency),
		Reason:        strings.TrimSpace(in.Reason),
		Status:        strings.TrimSpace(in.Status),
		EvidenceDueBy: strings.TrimSpace(in.EvidenceDueBy),
		Timestamp:     in.Timestamp,
		DashboardURL:  dashURL,
	}
}

// PaddleInput models Paddle Classic / Billing dispute and high-risk transaction alerts.
type PaddleInput struct {
	AlertID        string
	AlertName      string // "payment_dispute_created" | "payment_dispute_closed" | "high_risk_transaction_created" | "high_risk_transaction_updated"
	ProjectName    string
	Amount         string
	Currency       string
	Fee            string
	CheckoutID     string
	OrderID        string
	SubscriptionID string
	CustomerID     string
	Email          string
	RiskScore      string
	Status         string
	EventTime      time.Time
	DashboardURL   string
}

const DefaultPaddleVendorDashboardURL = "https://vendors.paddle.com"

// FromPaddle converts a PaddleInput into a normalized Alert. Closed disputes
// default to SeverityInfo and SkipEmail=true to avoid noisy urgent emails.
func FromPaddle(in PaddleInput) Alert {
	name := strings.TrimSpace(in.AlertName)
	isClosed := strings.EqualFold(name, "payment_dispute_closed")
	sev := SeverityUrgent
	if isClosed {
		sev = SeverityInfo
	}
	dashURL := firstNonEmpty(in.DashboardURL, DefaultPaddleVendorDashboardURL)
	return Alert{
		Provider:        "paddle",
		EventType:       name,
		Severity:        sev,
		AlertID:         strings.TrimSpace(in.AlertID),
		OrderID:         strings.TrimSpace(in.OrderID),
		CheckoutID:      strings.TrimSpace(in.CheckoutID),
		SubscriptionID:  strings.TrimSpace(in.SubscriptionID),
		CustomerID:      strings.TrimSpace(in.CustomerID),
		CustomerEmail:   strings.TrimSpace(in.Email),
		ProjectName:     strings.TrimSpace(in.ProjectName),
		AmountFormatted: strings.TrimSpace(in.Amount),
		Currency:        strings.TrimSpace(in.Currency),
		Fee:             strings.TrimSpace(in.Fee),
		RiskScore:       strings.TrimSpace(in.RiskScore),
		Status:          strings.TrimSpace(in.Status),
		Timestamp:       in.EventTime,
		DashboardURL:    dashURL,
		SkipEmail:       isClosed,
	}
}

// InferSeverity determines default severity from an alert's event type and status.
func InferSeverity(a Alert) Severity {
	if a.Severity != "" {
		return a.Severity
	}
	ev := strings.ToLower(strings.TrimSpace(a.EventType))
	switch {
	case strings.Contains(ev, "closed") || strings.Contains(ev, "resolved"):
		return SeverityInfo
	case strings.Contains(ev, "dispute") || strings.Contains(ev, "chargeback") || strings.Contains(ev, "high_risk"):
		return SeverityUrgent
	case strings.Contains(ev, "refund"):
		return SeverityWarning
	default:
		return SeverityWarning
	}
}

// BuildPayload renders structured subject, headline, plain text, HTML, Discord
// fields, and deterministic deduplication key for an Alert.
func BuildPayload(a Alert, now time.Time) Payload {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	ts := a.Timestamp
	if ts.IsZero() {
		ts = now
	} else {
		ts = ts.UTC()
	}
	tsStr := ts.Format(time.RFC3339)

	sev := InferSeverity(a)
	provider := strings.TrimSpace(a.Provider)
	providerUpper := strings.ToUpper(provider)
	providerTitle := titleWord(provider)

	cur := strings.ToUpper(strings.TrimSpace(a.Currency))
	if cur == "" {
		cur = "USD"
	}
	amountLabel := cur + " unknown"
	if a.AmountCents != nil {
		amountLabel = fmt.Sprintf("%s %.2f", cur, float64(*a.AmountCents)/100.0)
	} else if a.AmountFormatted != "" {
		amountLabel = cur + " " + a.AmountFormatted
	}

	productLabel := firstNonEmpty(a.ProjectName, a.ProductName, a.ProductID, "Unknown product")
	refID := firstNonEmpty(a.DisputeID, a.OrderID, a.AlertID, a.ObjectID, "unknown")
	ev := strings.TrimSpace(a.EventType)
	evLower := strings.ToLower(ev)

	var headline, subject string
	prefix := providerUpper
	if prefix != "" {
		prefix += " "
	}
	switch {
	case sev == SeverityInfo && strings.Contains(evLower, "dispute"):
		st := firstNonEmpty(a.Status, "resolved")
		headline = fmt.Sprintf("INFO: %sDISPUTE CLOSED (%s)", prefix, st)
		subject = fmt.Sprintf("[%sDispute Closed] %s · %s · Ref %s", spaceSuffix(providerTitle), productLabel, amountLabel, refID)
	case strings.Contains(evLower, "high_risk"):
		headline = fmt.Sprintf("URGENT %sHIGH-RISK TRANSACTION (%s)", prefix, ev)
		subject = fmt.Sprintf("[URGENT HIGH-RISK TX] %s · %s · Ref %s", productLabel, amountLabel, refID)
	case sev == SeverityUrgent:
		headline = fmt.Sprintf("URGENT %sCHARGEBACK / DISPUTE (%s)", prefix, ev)
		subject = fmt.Sprintf("[URGENT DISPUTE] %s · %s · Ref %s", productLabel, amountLabel, refID)
	default:
		headline = fmt.Sprintf("%sORDER REFUNDED (%s)", prefix, ev)
		subject = fmt.Sprintf("[%sRefund] %s · %s · Ref %s", spaceSuffix(providerTitle), productLabel, amountLabel, refID)
	}

	prodVal := productLabel
	if a.ProductName != "" && a.ProjectName != "" && a.ProductName != a.ProjectName {
		prodVal += " (" + a.ProductName + ")"
	}
	custVal := firstNonEmpty(a.CustomerEmail, "unknown")
	if a.CustomerName != "" {
		custVal += " (" + a.CustomerName + ")"
	}

	fields := []Field{
		{Name: "Product", Value: prodVal, Inline: true},
		{Name: "Amount", Value: amountLabel, Inline: true},
		{Name: "Customer", Value: custVal, Inline: true},
	}
	if provider != "" {
		fields = append(fields, Field{Name: "Provider", Value: providerTitle, Inline: true})
	}
	if a.OrderID != "" {
		fields = append(fields, Field{Name: "Order ID", Value: a.OrderID, Inline: true})
	}
	if a.DisputeID != "" {
		fields = append(fields, Field{Name: "Dispute ID", Value: a.DisputeID, Inline: true})
	}
	if a.AlertID != "" {
		fields = append(fields, Field{Name: "Alert ID", Value: a.AlertID, Inline: true})
	}
	if a.SubscriptionID != "" {
		fields = append(fields, Field{Name: "Subscription ID", Value: a.SubscriptionID, Inline: true})
	}
	if a.CheckoutID != "" {
		fields = append(fields, Field{Name: "Checkout ID", Value: a.CheckoutID, Inline: true})
	}
	if a.CustomerID != "" {
		fields = append(fields, Field{Name: "Customer ID", Value: a.CustomerID, Inline: true})
	}
	if a.Status != "" {
		fields = append(fields, Field{Name: "Status", Value: a.Status, Inline: true})
	}
	if a.Reason != "" {
		fields = append(fields, Field{Name: "Reason", Value: a.Reason, Inline: true})
	}
	if a.Fee != "" {
		fields = append(fields, Field{Name: "Fee", Value: a.Fee, Inline: true})
	}
	if a.RiskScore != "" {
		fields = append(fields, Field{Name: "Risk Score", Value: a.RiskScore, Inline: true})
	}
	if a.EvidenceDueBy != "" {
		fields = append(fields, Field{Name: "Evidence Due By", Value: a.EvidenceDueBy, Inline: true})
	}

	lines := make([]string, 0, len(fields)+4)
	lines = append(lines, headline)
	for _, f := range fields {
		lines = append(lines, f.Name+": "+f.Value)
	}
	lines = append(lines, "Timestamp: "+tsStr)
	if a.DashboardURL != "" {
		lines = append(lines, "Dashboard: "+a.DashboardURL)
	}
	if sev == SeverityUrgent {
		lines = append(lines, "Action Required: Review and submit dispute evidence immediately before the deadline to avoid automatic chargeback loss.")
	}

	text := strings.Join(lines, "\n")
	htmlBody := fmt.Sprintf(`<pre style="font-family:monospace;white-space:pre-wrap">%s</pre>`, html.EscapeString(text))

	dedupeKey := strings.TrimSpace(a.DedupeKey)
	if dedupeKey == "" {
		dedupeProv := firstNonEmpty(strings.ToLower(provider), "billing")
		dedupeID := firstNonEmpty(a.DisputeID, a.AlertID, a.OrderID, a.ObjectID, "unknown")
		dedupeStatus := firstNonEmpty(strings.ToLower(a.Status), "default")
		dedupeKey = fmt.Sprintf("%s:%s:%s:%s", dedupeProv, strings.ToLower(ev), dedupeID, dedupeStatus)
	}

	return Payload{
		Severity:     sev,
		Subject:      subject,
		Headline:     headline,
		Text:         text,
		HTML:         htmlBody,
		DashboardURL: a.DashboardURL,
		DedupeKey:    dedupeKey,
		Fields:       fields,
		Timestamp:    tsStr,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func titleWord(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

func spaceSuffix(s string) string {
	if s == "" {
		return ""
	}
	return s + " "
}
