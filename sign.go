package disputealerts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderWebhookTimestamp holds the Unix timestamp (seconds) of delivery.
	HeaderWebhookTimestamp = "X-Dispute-Alert-Timestamp"
	// HeaderWebhookSignature holds the HMAC-SHA256 signature formatted as "v1=<hex>".
	HeaderWebhookSignature = "X-Dispute-Alert-Signature"
	// HeaderWebhookID holds the deterministic alert deduplication key.
	HeaderWebhookID = "X-Dispute-Alert-Id"

	// DefaultVerifyTolerance is the default replay window for VerifyWebhookSignature.
	DefaultVerifyTolerance = 5 * time.Minute
)

var (
	ErrMissingSecret    = errors.New("disputealerts: webhook signing secret is empty")
	ErrMissingHeaders   = errors.New("disputealerts: missing signature headers")
	ErrInvalidTimestamp = errors.New("disputealerts: invalid or expired webhook timestamp")
	ErrInvalidSignature = errors.New("disputealerts: webhook signature mismatch")
)

// SignWebhook produces an HMAC-SHA256 signature ("v1=<hex>") over "<timestamp>.<body>".
func SignWebhook(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature validates X-Dispute-Alert-Timestamp and
// X-Dispute-Alert-Signature against body using constant-time HMAC comparison
// and replay-window enforcement.
func VerifyWebhookSignature(secret string, headers http.Header, body []byte, tolerance time.Duration, now time.Time) error {
	if strings.TrimSpace(secret) == "" {
		return ErrMissingSecret
	}
	tsRaw := strings.TrimSpace(headers.Get(HeaderWebhookTimestamp))
	sigHeader := strings.TrimSpace(headers.Get(HeaderWebhookSignature))
	if tsRaw == "" || sigHeader == "" {
		return ErrMissingHeaders
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || ts <= 0 {
		return ErrInvalidTimestamp
	}
	if tolerance <= 0 {
		tolerance = DefaultVerifyTolerance
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	delta := now.Sub(time.Unix(ts, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > tolerance {
		return fmt.Errorf("%w: skew %s exceeds %s", ErrInvalidTimestamp, delta.Round(time.Second), tolerance)
	}

	expected := SignWebhook(secret, ts, body)
	for _, candidate := range strings.Fields(sigHeader) {
		candidate = strings.TrimSuffix(strings.TrimSpace(candidate), ",")
		if hmac.Equal([]byte(candidate), []byte(expected)) {
			return nil
		}
	}
	return ErrInvalidSignature
}
