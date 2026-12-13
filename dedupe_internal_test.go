package disputealerts

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMemoryDedupStoreTTLExpirationDeterministic(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := NewMemoryDedupStore()
	store.now = func() time.Time { return now }

	// First claim succeeds.
	tok1, ok, err := store.ClaimWithToken(context.Background(), "k1", 30*time.Second)
	if err != nil || !ok || tok1 == "" {
		t.Fatalf("first claim = (%q, %v, %v), want (non-empty, true, nil)", tok1, ok, err)
	}

	// Immediately before expiry (29.999s): still active.
	now = now.Add(30*time.Second - time.Millisecond)
	if _, ok, err := store.ClaimWithToken(context.Background(), "k1", 30*time.Second); err != nil || ok {
		t.Fatalf("claim before expiry = (%v, %v), want (false, nil)", ok, err)
	}

	// Exact expiry boundary (30s): expired (!expiresAt.After(now)), new claim succeeds.
	now = now.Add(time.Millisecond)
	tok2, ok, err := store.ClaimWithToken(context.Background(), "k1", 30*time.Second)
	if err != nil || !ok || tok2 == "" || tok2 == tok1 {
		t.Fatalf("claim at exact expiry = (%q, %v, %v), want new token", tok2, ok, err)
	}

	// Stale owner releasing with tok1 must NOT delete tok2's active claim.
	if err := store.ReleaseWithToken(context.Background(), "k1", tok1); err != nil {
		t.Fatalf("ReleaseWithToken(stale): %v", err)
	}
	if _, ok, err := store.ClaimWithToken(context.Background(), "k1", 30*time.Second); err != nil || ok {
		t.Fatalf("claim after stale release = (%v, %v), want (false, nil) while tok2 is active", ok, err)
	}

	// Active owner releasing with tok2 succeeds.
	if err := store.ReleaseWithToken(context.Background(), "k1", tok2); err != nil {
		t.Fatalf("ReleaseWithToken(active): %v", err)
	}
	if _, ok, err := store.ClaimWithToken(context.Background(), "k1", 30*time.Second); err != nil || !ok {
		t.Fatalf("claim after valid release = (%v, %v), want (true, nil)", ok, err)
	}

	// Lazy sweep removes expired keys once >= 1 minute has elapsed.
	_, okOther, err := store.ClaimWithToken(context.Background(), "k_old", 10*time.Second)
	if err != nil || !okOther {
		t.Fatalf("claim k_old failed: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, ok, err := store.ClaimWithToken(context.Background(), "k_trigger", 30*time.Second); err != nil || !ok {
		t.Fatalf("claim k_trigger failed: %v", err)
	}
	store.mu.Lock()
	_, oldStillPresent := store.entries["k_old"]
	_, k1StillPresent := store.entries["k1"]
	store.mu.Unlock()
	if oldStillPresent || k1StillPresent {
		t.Fatalf("expected lazy sweep to evict expired entries, got k_old=%v k1=%v", oldStillPresent, k1StillPresent)
	}
}

func TestUnicodeSafeTruncationAndTitleWord(t *testing.T) {
	t.Parallel()

	samples := []string{
		"café résumé naïve",
		"日本語のテスト文字列です",
		"🚨🔥💳 Chargeback alert 🚀✨",
		"äöüß provider",
	}
	for _, s := range samples {
		for max := 1; max <= 12; max++ {
			got := truncateStr(s, max)
			if !utf8.ValidString(got) {
				t.Fatalf("truncateStr(%q, %d) produced invalid UTF-8: %q", s, max, got)
			}
			got16 := truncateUTF16(s, max)
			if !utf8.ValidString(got16) {
				t.Fatalf("truncateUTF16(%q, %d) produced invalid UTF-8: %q", s, max, got16)
			}
			if utf16Len(got16) > max {
				t.Fatalf("truncateUTF16(%q, %d) len = %d > %d", s, max, utf16Len(got16), max)
			}
		}
	}

	if got := titleWord("éclair"); got != "Éclair" || !utf8.ValidString(got) {
		t.Fatalf("titleWord(éclair) = %q, want Éclair", got)
	}
	if got := titleWord("日本語"); !utf8.ValidString(got) || got != "日本語" {
		t.Fatalf("titleWord(日本語) = %q", got)
	}

	// Emoji surrogate pair boundary: "🚨a" is 2+1=3 UTF-16 units; maxUnits=1 must not emit partial rune.
	if got := truncateUTF16("🚨a", 1); got != "" || !utf8.ValidString(got) {
		t.Fatalf("truncateUTF16(🚨a, 1) = %q, want empty", got)
	}
	if got := truncateStr(strings.Repeat("é", 10), 6); got != "ééé..." {
		t.Fatalf("truncateStr accented = %q, want ééé...", got)
	}
}

func TestBackoffHonorsRetryAfterAboveCapAndWithJitter(t *testing.T) {
	t.Parallel()

	policy := RetryPolicy{
		MaxAttempts:    3,
		InitialBackoff: 100 * time.Millisecond,
		MaxBackoff:     5 * time.Second,
		Multiplier:     2.0,
		DisableJitter:  false,
	}.normalized()

	for i := 0; i < 50; i++ {
		if d := policy.backoff(1, 60*time.Second); d < 60*time.Second {
			t.Fatalf("backoff(1, 60s) = %v, must be >= 60s", d)
		}
		if d := policy.backoff(1, time.Second); d < time.Second {
			t.Fatalf("backoff(1, 1s) = %v, must be >= 1s even with jitter", d)
		}
	}

	// HTTP-date Retry-After parsing (RFC 7231 GMT format).
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	httpDate := now.Add(45 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(httpDate, now); got != 45*time.Second {
		t.Fatalf("parseRetryAfter(HTTP-date) = %v, want 45s", got)
	}

	// Cancellation during a long Retry-After wait returns promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := sleepContext(ctx, 60*time.Second); err == nil {
		t.Fatal("expected context error during long sleep")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("sleepContext did not abort promptly on cancel")
	}
}
