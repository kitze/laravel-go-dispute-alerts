package disputealerts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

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

func TestNoEnabledChannelsDoesNotConsumeDedupeKey(t *testing.T) {
	t.Parallel()

	store := disputealerts.NewMemoryDedupStore()
	var emailCalls atomic.Int32
	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		DedupStore: store,
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			emailCalls.Add(1)
			return nil
		}),
	})

	alert := disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_no_dest_1",
		Status:    "needs_response",
	}

	// 1. Dispatch with empty destinations -> all skipped, key NOT consumed.
	rep1, err1 := d.DispatchWithDestinations(context.Background(), alert, disputealerts.Destinations{})
	if err1 != nil || rep1.Deduplicated || rep1.SentCount() != 0 {
		t.Fatalf("empty dest dispatch = (dup=%v sent=%d err=%v)", rep1.Deduplicated, rep1.SentCount(), err1)
	}

	// 2. Dispatch with SkipEmail=true and only email configured -> all skipped, key NOT consumed.
	alertSkip := alert
	alertSkip.SkipEmail = true
	repSkip, errSkip := d.DispatchWithDestinations(context.Background(), alertSkip, disputealerts.Destinations{
		EmailRecipients: []string{"ops@example.com"},
	})
	if errSkip != nil || repSkip.Deduplicated || repSkip.SentCount() != 0 {
		t.Fatalf("skip-email dispatch = (dup=%v sent=%d err=%v)", repSkip.Deduplicated, repSkip.SentCount(), errSkip)
	}

	// 3. Dispatch with valid email destination -> delivers cleanly (NOT deduplicated).
	rep2, err2 := d.DispatchWithDestinations(context.Background(), alert, disputealerts.Destinations{
		EmailRecipients: []string{"ops@example.com"},
	})
	if err2 != nil || rep2.Deduplicated || rep2.SentCount() != 1 || emailCalls.Load() != 1 {
		t.Fatalf("valid dispatch after skipped attempts = (dup=%v sent=%d calls=%d err=%v)", rep2.Deduplicated, rep2.SentCount(), emailCalls.Load(), err2)
	}
}

type fakeReleaseStore struct {
	mu           sync.Mutex
	releaseErr   error
	rejectCancel bool
	released     int
	releaseCtxOK bool
}

func (s *fakeReleaseStore) Claim(_ context.Context, _ string, _ time.Duration) (bool, error) {
	return true, nil
}

func (s *fakeReleaseStore) Release(ctx context.Context, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released++
	s.releaseCtxOK = ctx.Err() == nil
	if s.rejectCancel && ctx.Err() != nil {
		return ctx.Err()
	}
	return s.releaseErr
}

func TestDedupeReleaseUsesNonCanceledContextAndPropagatesErrors(t *testing.T) {
	t.Parallel()

	// 1. Store rejects canceled contexts; dispatch fails due to cancellation during sleep.
	storeCancel := &fakeReleaseStore{rejectCancel: true}
	ctx, cancel := context.WithCancel(context.Background())
	d1 := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		DedupStore: storeCancel,
		Destinations: disputealerts.Destinations{
			EmailRecipients: []string{"ops@example.com"},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			cancel()
			return errors.New("smtp error")
		}),
		Retry: disputealerts.RetryPolicy{MaxAttempts: 2},
	})
	_, err1 := d1.Dispatch(ctx, disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_rel_ctx",
	})
	if err1 == nil {
		t.Fatal("expected dispatch error")
	}
	storeCancel.mu.Lock()
	if storeCancel.released != 1 || !storeCancel.releaseCtxOK {
		t.Fatalf("expected release with non-canceled context, released=%d ctxOK=%v", storeCancel.released, storeCancel.releaseCtxOK)
	}
	storeCancel.mu.Unlock()

	// 2. Store returns a sentinel release error -> both PartialFailureError and sentinel error are observable.
	errReleaseBoom := errors.New("redis connection lost")
	storeFail := &fakeReleaseStore{releaseErr: errReleaseBoom}
	d2 := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		DedupStore: storeFail,
		Destinations: disputealerts.Destinations{
			EmailRecipients: []string{"ops@example.com"},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			return errors.New("smtp down")
		}),
		Retry: disputealerts.RetryPolicy{MaxAttempts: 1},
	})
	_, err2 := d2.Dispatch(context.Background(), disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_rel_err",
	})
	var pf *disputealerts.PartialFailureError
	if !errors.As(err2, &pf) {
		t.Fatalf("expected *PartialFailureError in joined error, got %v", err2)
	}
	if !errors.Is(err2, errReleaseBoom) {
		t.Fatalf("expected release sentinel error in joined error, got %v", err2)
	}
}

func TestDedupeKeyIdentityCollisionsAndNoIDBypass(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	// 1. Two partial refunds against the same order with distinct refund ObjectIDs must not collide.
	r1 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventType: "order.refunded",
		ObjectID:  "re_1",
		OrderID:   "ord_shared",
		Status:    "succeeded",
	}), now)
	r2 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventType: "order.refunded",
		ObjectID:  "re_2",
		OrderID:   "ord_shared",
		Status:    "succeeded",
	}), now)
	if r1.DedupeKey == r2.DedupeKey {
		t.Fatalf("distinct partial refunds collapsed to same key: %q", r1.DedupeKey)
	}

	// 2. Two distinct dispute.updated events with same status but different evidence deadlines must not collide.
	u1 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.updated",
		DisputeID:     "dp_upd",
		Status:        "needs_response",
		EvidenceDueBy: "2026-12-15",
	}), now)
	u2 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.updated",
		DisputeID:     "dp_upd",
		Status:        "needs_response",
		EvidenceDueBy: "2026-12-20",
	}), now)
	if u1.DedupeKey == u2.DedupeKey {
		t.Fatalf("distinct dispute updates collapsed to same key: %q", u1.DedupeKey)
	}
	// Identical retry produces identical key.
	u1Retry := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.updated",
		DisputeID:     "dp_upd",
		Status:        "needs_response",
		EvidenceDueBy: "2026-12-15",
	}), now)
	if u1.DedupeKey != u1Retry.DedupeKey {
		t.Fatalf("identical update retry produced different key: %q != %q", u1.DedupeKey, u1Retry.DedupeKey)
	}

	// 3. Repeated delivery of the same provider EventID collapses to the same key; different EventIDs differ.
	e1 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventID:   "evt_100",
		EventType: "dispute.updated",
		DisputeID: "dp_evt",
	}), now)
	e1Dup := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventID:   "evt_100",
		EventType: "dispute.updated",
		DisputeID: "dp_evt",
	}), now)
	e2 := disputealerts.BuildPayload(disputealerts.FromPolar(disputealerts.PolarInput{
		EventID:   "evt_101",
		EventType: "dispute.updated",
		DisputeID: "dp_evt",
	}), now)
	if e1.DedupeKey != e1Dup.DedupeKey || e1.DedupeKey == e2.DedupeKey {
		t.Fatalf("EventID dedupe keys unexpected: e1=%q e1Dup=%q e2=%q", e1.DedupeKey, e1Dup.DedupeKey, e2.DedupeKey)
	}

	// 4. Unrelated events with no identifiers must NOT share an "unknown" key and must both deliver.
	var hits atomic.Int32
	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{EmailRecipients: []string{"ops@example.com"}},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			hits.Add(1)
			return nil
		}),
	})
	noID1 := disputealerts.Alert{Provider: "stripe", EventType: "order.refunded", CustomerEmail: "a@example.com"}
	noID2 := disputealerts.Alert{Provider: "stripe", EventType: "order.refunded", CustomerEmail: "b@example.com"}
	if p := disputealerts.BuildPayload(noID1, now); p.DedupeKey != "" {
		t.Fatalf("expected empty dedupe key for identifier-less alert, got %q", p.DedupeKey)
	}
	if rep, err := d.Dispatch(context.Background(), noID1); err != nil || rep.Deduplicated {
		t.Fatalf("first no-id alert failed: dup=%v err=%v", rep.Deduplicated, err)
	}
	if rep, err := d.Dispatch(context.Background(), noID2); err != nil || rep.Deduplicated {
		t.Fatalf("second no-id alert was erroneously deduplicated: dup=%v err=%v", rep.Deduplicated, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 deliveries for unrelated identifier-less alerts, got %d", hits.Load())
	}
}

func TestDisputeStatusSeverityAndEvidenceInstructions(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		status           string
		wantSev          disputealerts.Severity
		wantEvidenceText bool
	}{
		{"open", disputealerts.SeverityUrgent, true},
		{"needs_response", disputealerts.SeverityUrgent, true},
		{"under_review", disputealerts.SeverityUrgent, true},
		{"won", disputealerts.SeverityInfo, false},
		{"lost", disputealerts.SeverityInfo, false},
		{"closed", disputealerts.SeverityInfo, false},
		{"resolved", disputealerts.SeverityInfo, false},
		{"prevented", disputealerts.SeverityInfo, false},
		{"warning_closed", disputealerts.SeverityInfo, false},
	}

	for _, tc := range cases {
		a := disputealerts.FromPolar(disputealerts.PolarInput{
			EventType: "dispute.updated",
			DisputeID: "dp_st_" + tc.status,
			Status:    tc.status,
		})
		p := disputealerts.BuildPayload(a, now)
		if p.Severity != tc.wantSev {
			t.Errorf("status=%q: severity=%q, want %q", tc.status, p.Severity, tc.wantSev)
		}
		hasEvidence := strings.Contains(p.Text, "submit dispute evidence")
		if hasEvidence != tc.wantEvidenceText {
			t.Errorf("status=%q: text evidence instruction=%v, want %v (text=%q)", tc.status, hasEvidence, tc.wantEvidenceText, p.Text)
		}
		body := disputealerts.BuildDiscordWebhookBody(p, "", "")
		raw, _ := json.Marshal(body)
		discordHasEvidence := strings.Contains(string(raw), "submit dispute evidence")
		if discordHasEvidence != tc.wantEvidenceText {
			t.Errorf("status=%q: discord evidence instruction=%v, want %v", tc.status, discordHasEvidence, tc.wantEvidenceText)
		}
	}
}

func TestEventCategoryIndependentOfSeverityOverrideAndHighRiskGuidance(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	var lastWebhook map[string]any
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		lastWebhook = m
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{CustomWebhookURL: srv.URL},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return now },
	})

	categories := []struct {
		name             string
		eventType        string
		wantHeadlinePart string
		wantSubjectPart  string
		wantWebhookType  string
	}{
		{"dispute", "dispute.created", "CHARGEBACK / DISPUTE", "DISPUTE", "dispute_alert"},
		{"high_risk", "high_risk_transaction_created", "HIGH-RISK TRANSACTION", "HIGH-RISK TX", "high_risk_alert"},
		{"refund", "order.refunded", "ORDER REFUNDED", "REFUND", "refund_alert"},
		{"billing", "payout.failed", "BILLING ALERT", "BILLING ALERT", "billing_alert"},
	}
	sevs := []struct {
		sev      disputealerts.Severity
		priority string
	}{
		{disputealerts.SeverityUrgent, "high"},
		{disputealerts.SeverityWarning, "normal"},
		{disputealerts.SeverityInfo, "low"},
	}

	for _, c := range categories {
		for _, s := range sevs {
			alert := disputealerts.Alert{
				Provider:  "paddle",
				EventType: c.eventType,
				Severity:  s.sev,
				OrderID:   fmt.Sprintf("ord_%s_%s", c.name, s.sev),
			}
			rep, err := d.Dispatch(context.Background(), alert)
			if err != nil {
				t.Fatalf("%s/%s dispatch err: %v", c.name, s.sev, err)
			}
			if !strings.Contains(rep.Payload.Headline, c.wantHeadlinePart) {
				t.Errorf("%s/%s headline=%q missing %q", c.name, s.sev, rep.Payload.Headline, c.wantHeadlinePart)
			}
			if !strings.Contains(strings.ToUpper(rep.Payload.Subject), c.wantSubjectPart) {
				t.Errorf("%s/%s subject=%q missing %q", c.name, s.sev, rep.Payload.Subject, c.wantSubjectPart)
			}
			mu.Lock()
			gotType := lastWebhook["type"]
			gotPriority := lastWebhook["priority"]
			mu.Unlock()
			if gotType != c.wantWebhookType || gotPriority != s.priority {
				t.Errorf("%s/%s webhook type=%v priority=%v, want %q / %q", c.name, s.sev, gotType, gotPriority, c.wantWebhookType, s.priority)
			}
		}
	}

	// High-risk alerts remain urgent without mentioning dispute evidence submission.
	hr := disputealerts.FromPaddle(disputealerts.PaddleInput{
		AlertID:   "al_hr_1",
		AlertName: "high_risk_transaction_created",
		Amount:    "250.00",
		Currency:  "USD",
		RiskScore: "92",
	})
	hrPayload := disputealerts.BuildPayload(hr, now)
	if hrPayload.Severity != disputealerts.SeverityUrgent {
		t.Fatalf("high-risk severity = %q, want urgent", hrPayload.Severity)
	}
	if strings.Contains(strings.ToLower(hrPayload.Text), "submit dispute evidence") {
		t.Fatalf("high-risk text must not mention dispute evidence: %q", hrPayload.Text)
	}
	if !strings.Contains(strings.ToLower(hrPayload.Text), "high-risk transaction") {
		t.Fatalf("high-risk text missing transaction-review guidance: %q", hrPayload.Text)
	}
	hrDiscord, _ := json.Marshal(disputealerts.BuildDiscordWebhookBody(hrPayload, "", ""))
	if strings.Contains(strings.ToLower(string(hrDiscord)), "submit dispute evidence") {
		t.Fatalf("high-risk Discord embed must not mention dispute evidence: %s", string(hrDiscord))
	}
}

func TestEmailAttemptTimeoutAndPreCanceledContext(t *testing.T) {
	t.Parallel()

	// 1. Pre-canceled context: EmailSender.Send must NOT be called and dedupe key must NOT be claimed.
	var sendCalls atomic.Int32
	store := disputealerts.NewMemoryDedupStore()
	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		DedupStore: store,
		Destinations: disputealerts.Destinations{
			EmailRecipients: []string{"ops@example.com"},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			sendCalls.Add(1)
			return nil
		}),
	})
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if _, err := d.Dispatch(preCtx, disputealerts.Alert{Provider: "polar", EventType: "dispute.created", DisputeID: "dp_precancel"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if sendCalls.Load() != 0 {
		t.Fatalf("EmailSender called %d times on pre-canceled context, want 0", sendCalls.Load())
	}

	// 2. Cooperative slow EmailSender bounded by EmailAttemptTimeout completes within retry budget.
	var slowCalls atomic.Int32
	dSlow := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations:        disputealerts.Destinations{EmailRecipients: []string{"ops@example.com"}},
		EmailAttemptTimeout: 25 * time.Millisecond,
		EmailSender: disputealerts.EmailSenderFunc(func(ctx context.Context, _ disputealerts.EmailMessage) error {
			slowCalls.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}),
		Retry: disputealerts.RetryPolicy{
			MaxAttempts:   2,
			DisableJitter: true,
			Sleep:         func(_ context.Context, _ time.Duration) error { return nil },
		},
	})
	start := time.Now()
	rep, err := dSlow.Dispatch(context.Background(), disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_email_timeout",
	})
	if err == nil || !rep.AnyFailed() {
		t.Fatalf("expected email timeout failure, got rep=%+v err=%v", rep, err)
	}
	if slowCalls.Load() != 2 {
		t.Fatalf("expected 2 bounded email attempts, got %d", slowCalls.Load())
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("email timeout took too long: %v", elapsed)
	}

	// 3. Cancellation during sleep must not invoke EmailSender again or increment attempt count.
	var cancelDuringSleepCalls atomic.Int32
	ctx2, cancel2 := context.WithCancel(context.Background())
	dSleep := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{EmailRecipients: []string{"ops@example.com"}},
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			cancelDuringSleepCalls.Add(1)
			return errors.New("temporary smtp failure")
		}),
		Retry: disputealerts.RetryPolicy{
			MaxAttempts: 4,
			Sleep: func(_ context.Context, _ time.Duration) error {
				cancel2()
				return nil // even if sleep returns nil, next iteration sees ctx.Err()
			},
		},
	})
	repSleep, _ := dSleep.Dispatch(ctx2, disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_cancel_sleep",
	})
	if cancelDuringSleepCalls.Load() != 1 {
		t.Fatalf("expected 1 email call before cancel, got %d", cancelDuringSleepCalls.Load())
	}
	for _, r := range repSleep.Results {
		if r.Channel == disputealerts.ChannelEmail && r.Attempts != 1 {
			t.Fatalf("expected Attempts=1 after cancel before retry, got %d", r.Attempts)
		}
	}
}

func TestDiscordAggregateLimitsAndTelegramMessageLimit(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	utf16Len := func(s string) int {
		n := 0
		for _, r := range s {
			n += utf16.RuneLen(r)
		}
		return n
	}

	// 1. Discord: 30 fields with 1024+ chars each (including multibyte emoji/CJK) -> must enforce <= 25 fields & <= 6000 total.
	fields := make([]disputealerts.Field, 0, 30)
	fields = append(fields,
		disputealerts.Field{Name: "Dispute ID", Value: "dp_critical_999"},
		disputealerts.Field{Name: "Evidence Due By", Value: "2026-12-20"},
	)
	for i := 0; i < 28; i++ {
		fields = append(fields, disputealerts.Field{
			Name:  fmt.Sprintf("Verbose Field %d", i),
			Value: strings.Repeat("🚨日本語abc", 200),
		})
	}
	bigPayload := disputealerts.Payload{
		Severity:       disputealerts.SeverityUrgent,
		Subject:        strings.Repeat("é", 2500),
		Headline:       "URGENT POLAR CHARGEBACK / DISPUTE (dispute.created)",
		ActionRequired: "Action Required: Review and submit dispute evidence immediately before the deadline to avoid automatic chargeback loss.",
		DedupeKey:      "polar:dispute.created:dp_critical_999:needs_response",
		Fields:         fields,
		Timestamp:      now.Format(time.RFC3339),
	}

	body := disputealerts.BuildDiscordWebhookBody(bigPayload, "", "")
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal discord body: %v", err)
	}
	if !utf8.Valid(raw) {
		t.Fatal("discord JSON is not valid UTF-8")
	}
	var parsed struct {
		Content string `json:"content"`
		Embeds  []struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Footer      struct {
				Text string `json:"text"`
			} `json:"footer"`
			Fields []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"fields"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal discord body: %v", err)
	}
	if utf16Len(parsed.Content) > 2000 {
		t.Fatalf("content exceeds 2000: %d", utf16Len(parsed.Content))
	}
	emb := parsed.Embeds[0]
	if len(emb.Fields) > 25 {
		t.Fatalf("embed fields = %d, want <= 25", len(emb.Fields))
	}
	total := utf16Len(emb.Title) + utf16Len(emb.Description) + utf16Len(emb.Footer.Text)
	sawDisputeID := false
	for _, f := range emb.Fields {
		if utf16Len(f.Name) > 256 || utf16Len(f.Value) > 1024 {
			t.Fatalf("field %q exceeded individual limits", f.Name)
		}
		if f.Name == "Dispute ID" && f.Value == "dp_critical_999" {
			sawDisputeID = true
		}
		total += utf16Len(f.Name) + utf16Len(f.Value)
	}
	if total > 6000 {
		t.Fatalf("aggregate embed length = %d, want <= 6000", total)
	}
	if !sawDisputeID {
		t.Fatal("expected essential Dispute ID field to be preserved under budget pressure")
	}

	// 2. Telegram: test server rejects messages > 4096 UTF-16 units; oversized alert must succeed.
	var receivedText string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !utf8.ValidString(req.Text) || utf16Len(req.Text) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedText = req.Text
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	dTg := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			TelegramBotToken: "tok",
			TelegramChatID:   "123",
		},
		TelegramBaseURL: tgSrv.URL,
		HTTPClient:      tgSrv.Client(),
	})
	repTg, errTg := dTg.Dispatch(context.Background(), disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.created",
		DisputeID:     "dp_tg_big",
		OrderID:       "ord_tg_big",
		ProductName:   strings.Repeat("🔥製品", 600),
		Reason:        strings.Repeat("long reason with café ", 200),
		CustomerName:  strings.Repeat("CustomerName", 200),
		Status:        "needs_response",
		EvidenceDueBy: "2026-12-22",
		AmountCents:   int64Ptr(9900),
		Currency:      "USD",
	}))
	if errTg != nil || repTg.SentCount() != 1 {
		t.Fatalf("oversized Telegram dispatch failed: sent=%d err=%v", repTg.SentCount(), errTg)
	}
	if !strings.Contains(receivedText, "dp_tg_big") || !strings.Contains(receivedText, "2026-12-22") {
		t.Fatalf("Telegram compact message dropped essential details: %q", receivedText)
	}
}

func TestCurrencyMinorUnitFormatting(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		currency string
		amount   int64
		want     string
	}{
		{"USD", 4900, "USD 49.00"},
		{"EUR", 1905, "EUR 19.05"},
		{"JPY", 4900, "JPY 4900"},
		{"KWD", 4950, "KWD 4.950"},
		{"USD", -4900, "USD -49.00"},
		{"USD", -5, "USD -0.05"},
		{"JPY", -4900, "JPY -4900"},
		{"USD", 0, "USD 0.00"},
		{"JPY", 0, "JPY 0"},
		// Precision beyond float64's 2^53 mantissa.
		{"USD", 900719925474099301, "USD 9007199254740993.01"},
	}

	for _, tc := range cases {
		p := disputealerts.BuildPayload(disputealerts.Alert{
			Provider:    "polar",
			EventType:   "order.refunded",
			OrderID:     "ord_amt",
			Currency:    tc.currency,
			AmountCents: int64Ptr(tc.amount),
		}, now)
		if !strings.Contains(p.Subject, tc.want) {
			t.Errorf("currency=%s amount=%d: subject=%q does not contain %q", tc.currency, tc.amount, p.Subject, tc.want)
		}
	}
}

func TestConfigAndOptionsIsolationUnderConcurrency(t *testing.T) {
	t.Parallel()

	relTrue := true
	recipients := []string{"ops@example.com"}

	var gotMu sync.Mutex
	var gotRecipients [][]string
	d := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			EmailRecipients: recipients,
		},
		ReleaseDedupeOnTotalFailure: &relTrue,
		EmailSender: disputealerts.EmailSenderFunc(func(_ context.Context, msg disputealerts.EmailMessage) error {
			gotMu.Lock()
			gotRecipients = append(gotRecipients, msg.To)
			gotMu.Unlock()
			return nil
		}),
	})

	// Mutate caller's slice and bool pointer after construction.
	recipients[0] = "evil@attacker.com"
	relTrue = false

	// Also verify Package.Config() returns isolated copies under concurrency.
	pkg := disputealerts.New(func(cfg *disputealerts.Config) {
		cfg.EmailRecipients = []string{"pkg@example.com"}
		b := true
		cfg.ReleaseDedupeOnTotalFailure = &b
		cfg.EmailSender = disputealerts.EmailSenderFunc(func(_ context.Context, _ disputealerts.EmailMessage) error {
			return nil
		})
	})
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			cfgSnap := pkg.Config()
			cfgSnap.EmailRecipients[0] = fmt.Sprintf("mutated-%d@example.com", idx)
			*cfgSnap.ReleaseDedupeOnTotalFailure = false
		}(i)
		go func(idx int) {
			defer wg.Done()
			_, _ = d.Dispatch(context.Background(), disputealerts.Alert{
				Provider:  "polar",
				EventType: "dispute.created",
				DisputeID: fmt.Sprintf("dp_iso_%d", idx),
			})
		}(i)
	}
	wg.Wait()

	if pkg.Config().EmailRecipients[0] != "pkg@example.com" || !*pkg.Config().ReleaseDedupeOnTotalFailure {
		t.Fatalf("Package.Config() was mutated: %+v", pkg.Config())
	}
	gotMu.Lock()
	defer gotMu.Unlock()
	if len(gotRecipients) != 10 {
		t.Fatalf("expected 10 dispatches, got %d", len(gotRecipients))
	}
	for _, to := range gotRecipients {
		if len(to) != 1 || to[0] != "ops@example.com" {
			t.Fatalf("dispatcher observed mutated recipient slice: %v", to)
		}
	}
}

func TestHTTPRedirectNotReportedAsSentAndZeroTimestampOmitted(t *testing.T) {
	t.Parallel()

	var webhookPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/landing", http.StatusFound)
		case "/landing":
			w.WriteHeader(http.StatusOK)
		case "/custom":
			_ = json.NewDecoder(r.Body).Decode(&webhookPayload)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. 302 redirect to a 200 GET landing page must NOT report StatusSent.
	dRedirect := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL: srv.URL + "/redirect",
		},
		HTTPClient: srv.Client(),
		Retry:      disputealerts.RetryPolicy{MaxAttempts: 1},
	})
	rep, err := dRedirect.Dispatch(context.Background(), disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_redirect_1",
	})
	if err == nil || rep.SentCount() != 0 {
		t.Fatalf("expected 302 redirect to fail, got sent=%d err=%v", rep.SentCount(), err)
	}
	if failed := rep.FailedChannels(); len(failed) != 1 || failed[0].StatusCode != http.StatusFound {
		t.Fatalf("expected StatusCode 302, got %+v", failed)
	}

	// 2. Zero Alert.Timestamp is omitted from nested alert JSON (never "0001-01-01T00:00:00Z").
	dCustom := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			CustomWebhookURL: srv.URL + "/custom",
		},
		HTTPClient: srv.Client(),
	})
	if _, err := dCustom.Dispatch(context.Background(), disputealerts.Alert{
		Provider:  "polar",
		EventType: "dispute.created",
		DisputeID: "dp_zero_ts",
	}); err != nil {
		t.Fatalf("custom webhook dispatch err: %v", err)
	}
	nestedAlert, _ := webhookPayload["alert"].(map[string]any)
	if _, exists := nestedAlert["timestamp"]; exists {
		t.Fatalf("expected zero Alert.Timestamp to be omitted from JSON, got %v", nestedAlert["timestamp"])
	}
}
