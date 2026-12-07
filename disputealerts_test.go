package disputealerts_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	disputealerts "github.com/kitze/laravel-go-dispute-alerts"
)

func int64Ptr(v int64) *int64 { return &v }

func TestBuildPayloadPolarAndPaddle(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Polar urgent dispute
	polarAlert := disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.created",
		ObjectID:      "dp_1",
		OrderID:       "ord_99",
		DisputeID:     "dp_1",
		CustomerEmail: "buyer@example.com",
		CustomerName:  "Alice <Admin>",
		ProjectName:   "Kaching",
		ProductName:   "Pro Annual",
		AmountCents:   int64Ptr(4900),
		Currency:      "usd",
		Reason:        "fraudulent",
		Status:        "needs_response",
		EvidenceDueBy: "2026-12-14",
	})
	p := disputealerts.BuildPayload(polarAlert, now)
	if p.Severity != disputealerts.SeverityUrgent {
		t.Fatalf("severity = %q, want urgent", p.Severity)
	}
	if !strings.Contains(p.Subject, "[URGENT DISPUTE]") || !strings.Contains(p.Subject, "USD 49.00") {
		t.Fatalf("unexpected subject: %q", p.Subject)
	}
	if !strings.Contains(p.Text, "Action Required:") || !strings.Contains(p.DashboardURL, "dispute=dp_1") {
		t.Fatalf("unexpected text/dashboard: %q / %q", p.Text, p.DashboardURL)
	}
	if strings.Contains(p.HTML, "<Admin>") || !strings.Contains(p.HTML, "&lt;Admin&gt;") {
		t.Fatalf("expected HTML-escaped customer name in HTML body: %s", p.HTML)
	}
	if p.DedupeKey != "polar:dispute.created:dp_1:needs_response" {
		t.Fatalf("dedupeKey = %q", p.DedupeKey)
	}

	// Polar refund -> warning
	refund := disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:   "order.refunded",
		ObjectID:    "ord_55",
		OrderID:     "ord_55",
		AmountCents: int64Ptr(1900),
		Currency:    "eur",
	})
	rp := disputealerts.BuildPayload(refund, now)
	if rp.Severity != disputealerts.SeverityWarning {
		t.Fatalf("refund severity = %q, want warning", rp.Severity)
	}
	if !strings.Contains(rp.Subject, "[Polar Refund]") || !strings.Contains(rp.Subject, "EUR 19.00") {
		t.Fatalf("unexpected refund subject: %q", rp.Subject)
	}

	// Paddle closed dispute -> info + SkipEmail
	paddleClosed := disputealerts.FromPaddle(disputealerts.PaddleInput{
		AlertID:     "al_7",
		AlertName:   "payment_dispute_closed",
		ProjectName: "Sizzy",
		Amount:      "79.00",
		Currency:    "USD",
		Status:      "won",
	})
	if !paddleClosed.SkipEmail {
		t.Fatal("expected Paddle closed dispute to set SkipEmail=true")
	}
	pp := disputealerts.BuildPayload(paddleClosed, now)
	if pp.Severity != disputealerts.SeverityInfo || !strings.Contains(pp.Subject, "[Paddle Dispute Closed]") {
		t.Fatalf("unexpected paddle closed payload: sev=%q subj=%q", pp.Severity, pp.Subject)
	}
}

func TestDiscordEmbedFormattingAndSeverityColors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		sev       disputealerts.Severity
		wantColor int
	}{
		{disputealerts.SeverityUrgent, 0xED4245},
		{disputealerts.SeverityWarning, 0xF59E0B},
		{disputealerts.SeverityInfo, 0x3B82F6},
	}
	for _, tc := range cases {
		p := disputealerts.BuildPayload(disputealerts.Alert{
			Provider:  "polar",
			EventType: "dispute.created",
			Severity:  tc.sev,
			OrderID:   "ord_1",
		}, now)
		body := disputealerts.BuildDiscordWebhookBody(p, "Billing Bot", "https://example.com/icon.png")
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal discord body: %v", err)
		}
		var parsed struct {
			Username  string `json:"username"`
			AvatarURL string `json:"avatar_url"`
			Content   string `json:"content"`
			Embeds    []struct {
				Title  string `json:"title"`
				Color  int    `json:"color"`
				Fields []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"fields"`
			} `json:"embeds"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("unmarshal discord body: %v", err)
		}
		if parsed.Username != "Billing Bot" || len(parsed.Embeds) != 1 || parsed.Embeds[0].Color != tc.wantColor {
			t.Fatalf("unexpected discord embed for %s: %+v", tc.sev, parsed)
		}
		if len(parsed.Embeds[0].Fields) == 0 {
			t.Fatalf("expected structured embed fields for %s", tc.sev)
		}
	}
}

func TestCustomWebhookHMACSigningAndVerification(t *testing.T) {
	t.Parallel()

	secret := "whsec_dispute_alerts_top_secret"
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	body := []byte(`{"type":"dispute_alert","severity":"urgent"}`)

	sig := disputealerts.SignWebhook(secret, now.Unix(), body)
	if !strings.HasPrefix(sig, "v1=") {
		t.Fatalf("expected v1= prefix, got %q", sig)
	}

	h := http.Header{}
	h.Set(disputealerts.HeaderWebhookTimestamp, "1796655600")
	h.Set(disputealerts.HeaderWebhookSignature, disputealerts.SignWebhook(secret, 1796655600, body))

	// Valid within tolerance
	if err := disputealerts.VerifyWebhookSignature(secret, h, body, 5*time.Minute, time.Unix(1796655630, 0).UTC()); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// Tampered body -> ErrInvalidSignature
	if err := disputealerts.VerifyWebhookSignature(secret, h, []byte(`{"tampered":true}`), 5*time.Minute, time.Unix(1796655630, 0).UTC()); !errors.Is(err, disputealerts.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Stale timestamp -> ErrInvalidTimestamp
	if err := disputealerts.VerifyWebhookSignature(secret, h, body, 5*time.Minute, time.Unix(1796655600+600, 0).UTC()); !errors.Is(err, disputealerts.ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp, got %v", err)
	}

	// Missing headers -> ErrMissingHeaders
	if err := disputealerts.VerifyWebhookSignature(secret, http.Header{}, body, 5*time.Minute, now); !errors.Is(err, disputealerts.ErrMissingHeaders) {
		t.Fatalf("expected ErrMissingHeaders, got %v", err)
	}
}

func TestDispatchSignedWebhookRetriesAndPartialFailure(t *testing.T) {
	t.Parallel()

	secret := "custom-signing-secret"
	now := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)

	var discordCalls atomic.Int32
	var webhookCalls atomic.Int32
	var verifiedSig atomic.Bool
	var sleepDurations []time.Duration
	var sleepMu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/discord":
			// Permanently fails with 400 -> should NOT retry!
			discordCalls.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		case "/webhook":
			n := webhookCalls.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if err := disputealerts.VerifyWebhookSignature(secret, r.Header, raw, 5*time.Minute, now); err == nil {
				verifiedSig.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var emailCalls atomic.Int32
	var sentEmail disputealerts.EmailMessage
	var emailMu sync.Mutex

	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL:   srv.URL + "/discord",
			CustomWebhookURL:    srv.URL + "/webhook",
			CustomWebhookSecret: secret,
			EmailRecipients:     []string{"Ops@Example.com", "ops@example.com", "finance@example.com, "},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, msg disputealerts.EmailMessage) error {
			emailCalls.Add(1)
			emailMu.Lock()
			sentEmail = msg
			emailMu.Unlock()
			return nil
		}),
		HTTPClient: srv.Client(),
		Retry: disputealerts.RetryPolicy{
			MaxAttempts:    3,
			InitialBackoff: 100 * time.Millisecond,
			MaxBackoff:     2 * time.Second,
			Multiplier:     2.0,
			DisableJitter:  true,
			Sleep: func(_ context.Context, dur time.Duration) error {
				sleepMu.Lock()
				sleepDurations = append(sleepDurations, dur)
				sleepMu.Unlock()
				return nil
			},
		},
		Now: func() time.Time { return now },
	})

	alert := disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:   "dispute.created",
		DisputeID:   "dp_retry_1",
		OrderID:     "ord_retry_1",
		AmountCents: int64Ptr(9900),
		Currency:    "USD",
		Status:      "needs_response",
	})

	report, err := d.Dispatch(context.Background(), alert)
	if err == nil {
		t.Fatal("expected PartialFailureError because Discord returned 400")
	}
	var pf *disputealerts.PartialFailureError
	if !errors.As(err, &pf) {
		t.Fatalf("expected *PartialFailureError, got %T: %v", err, err)
	}
	if !report.AnyFailed() || report.SentCount() != 2 || len(report.FailedChannels()) != 1 {
		t.Fatalf("unexpected report summary: sent=%d failed=%+v", report.SentCount(), report.FailedChannels())
	}
	if report.FailedChannels()[0].Channel != disputealerts.ChannelDiscord || report.FailedChannels()[0].Attempts != 1 {
		t.Fatalf("expected Discord to fail on attempt 1 without retry (400), got %+v", report.FailedChannels()[0])
	}
	if discordCalls.Load() != 1 {
		t.Fatalf("discord calls = %d, want 1 (400 is non-retryable)", discordCalls.Load())
	}
	if webhookCalls.Load() != 3 || !verifiedSig.Load() {
		t.Fatalf("webhook calls = %d, verifiedSig = %v, want 3 & true", webhookCalls.Load(), verifiedSig.Load())
	}
	if emailCalls.Load() != 1 || len(sentEmail.To) != 2 || sentEmail.To[0] != "ops@example.com" || sentEmail.To[1] != "finance@example.com" {
		t.Fatalf("unexpected email delivery: calls=%d msg=%+v", emailCalls.Load(), sentEmail)
	}
	sleepMu.Lock()
	if len(sleepDurations) != 2 || sleepDurations[0] != time.Second || sleepDurations[1] != 200*time.Millisecond {
		t.Fatalf("unexpected backoff durations: %v", sleepDurations)
	}
	sleepMu.Unlock()

	// Duplicate delivery must be deduplicated since 2 channels succeeded!
	report2, err2 := d.Dispatch(context.Background(), alert)
	if err2 != nil || !report2.Deduplicated {
		t.Fatalf("expected deduplicated second delivery, got dup=%v err=%v", report2.Deduplicated, err2)
	}
	if webhookCalls.Load() != 3 || emailCalls.Load() != 1 {
		t.Fatalf("deduplicated alert must not re-send to any channel")
	}
}

func TestAllChannelsFailedReleasesDedupeKeyForRetry(t *testing.T) {
	t.Parallel()

	var attempt atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempt.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL: srv.URL,
		},
		HTTPClient: srv.Client(),
		Retry: disputealerts.RetryPolicy{
			MaxAttempts: 1,
		},
	})

	alert := disputealerts.Alert{
		Provider:  "stripe",
		EventType: "charge.dispute.created",
		DisputeID: "dp_all_fail",
	}

	// First dispatch fails on all enabled channels -> releases dedupe key.
	rep1, err1 := d.Dispatch(context.Background(), alert)
	if err1 == nil || !rep1.AllEnabledFailed() {
		t.Fatalf("expected total failure on first attempt, got rep=%+v err=%v", rep1, err1)
	}

	// Second dispatch is NOT deduplicated and succeeds.
	rep2, err2 := d.Dispatch(context.Background(), alert)
	if err2 != nil || rep2.Deduplicated || rep2.SentCount() != 1 {
		t.Fatalf("expected successful retry after total failure release, got rep=%+v err=%v", rep2, err2)
	}
}

func TestAtomicDedupeUnderConcurrency(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL: srv.URL,
		},
		HTTPClient: srv.Client(),
	})

	alert := disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_race_1",
		Status:    "needs_response",
	}

	const workers = 40
	var wg sync.WaitGroup
	var dedupCount atomic.Int32
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			rep, err := d.Dispatch(context.Background(), alert)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if rep.Deduplicated {
				dedupCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 outbound dispatch, got %d", hits.Load())
	}
	if dedupCount.Load() != workers-1 {
		t.Fatalf("expected %d deduplicated calls, got %d", workers-1, dedupCount.Load())
	}
}

func TestLaravelPackageRegistration(t *testing.T) {
	t.Parallel()

	var discordHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		discordHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                            "testing",
		"APP_KEY":                            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                     "memory",
		"CACHE_STORE":                        "memory",
		"DISPUTE_ALERTS_DISCORD_WEBHOOK_URL": srv.URL,
		"DISPUTE_ALERTS_EMAIL_RECIPIENTS":    "alerts@example.com",
		"DISPUTE_ALERTS_MAX_ATTEMPTS":        "2",
	})

	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			disputealerts.New(func(cfg *disputealerts.Config) {
				cfg.HTTPClient = srv.Client()
				cfg.EmailSender = disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
					return nil
				})
			}),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/test-alert", func(r *web.Request) *web.Response {
					disp := disputealerts.DispatcherFrom(r.Context())
					if disp == nil {
						return web.Text("missing dispatcher").WithStatus(http.StatusInternalServerError)
					}
					rep, err := disp.Dispatch(r.Context(), disputealerts.FromPolar(disputealerts.PolarInput{
						EventType: "dispute.created",
						DisputeID: "dp_laravel_1",
					}))
					if err != nil {
						return web.Text(err.Error()).WithStatus(http.StatusInternalServerError)
					}
					return web.JSON(rep)
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	req := httptest.NewRequest(http.MethodPost, "http://localhost/test-alert", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if discordHits.Load() != 1 {
		t.Fatalf("discordHits = %d, want 1", discordHits.Load())
	}
}

func TestTelegramSkipEmailAndContextCancel(t *testing.T) {
	t.Parallel()

	var tgCalls atomic.Int32
	var retryHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bot") {
			tgCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		retryHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var emailCalled atomic.Bool
	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			TelegramBotToken: "tok123",
			TelegramChatID:   "-100999",
			EmailRecipients:  []string{"ops@example.com"},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			emailCalled.Store(true)
			return nil
		}),
		HTTPClient:      srv.Client(),
		TelegramBaseURL: srv.URL,
	})

	// Paddle closed dispute skips email while still notifying Telegram.
	rep, err := d.Dispatch(context.Background(), disputealerts.FromPaddle(disputealerts.PaddleInput{
		AlertID:   "al_closed_1",
		AlertName: "payment_dispute_closed",
		Amount:    "49.00",
		Currency:  "USD",
		Status:    "won",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if emailCalled.Load() {
		t.Fatal("expected email to be skipped for closed Paddle dispute")
	}
	if tgCalls.Load() != 1 || rep.SentCount() != 1 {
		t.Fatalf("expected 1 Telegram delivery, got tg=%d sent=%d", tgCalls.Load(), rep.SentCount())
	}

	// Context cancellation aborts retry backoff promptly.
	ctx, cancel := context.WithCancel(context.Background())
	dCancel := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL: srv.URL + "/retry",
		},
		HTTPClient: srv.Client(),
		Retry: disputealerts.RetryPolicy{
			MaxAttempts:    5,
			InitialBackoff: time.Second,
			Sleep: func(_ context.Context, _ time.Duration) error {
				cancel()
				return context.Canceled
			},
		},
	})
	repC, errC := dCancel.Dispatch(ctx, disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_cancel_1",
	})
	if errC == nil || !repC.AnyFailed() || retryHits.Load() != 1 {
		t.Fatalf("expected cancel after 1 attempt, got hits=%d err=%v", retryHits.Load(), errC)
	}
}

func TestMemoryDedupStoreTTLExpiration(t *testing.T) {
	t.Parallel()

	store := disputealerts.NewMemoryDedupStore()
	ok, err := store.Claim(context.Background(), "k1", 20*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("first claim = (%v, %v), want (true, nil)", ok, err)
	}
	ok2, err := store.Claim(context.Background(), "k1", 20*time.Millisecond)
	if err != nil || ok2 {
		t.Fatalf("duplicate claim = (%v, %v), want (false, nil)", ok2, err)
	}
	time.Sleep(30 * time.Millisecond)
	ok3, err := store.Claim(context.Background(), "k1", 20*time.Millisecond)
	if err != nil || !ok3 {
		t.Fatalf("expired claim = (%v, %v), want (true, nil)", ok3, err)
	}
}
