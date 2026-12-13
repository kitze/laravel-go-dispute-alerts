package disputealerts

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
)

// Config configures the disputealerts Laravel for Go package.
type Config struct {
	DiscordWebhookURL   string
	DiscordUsername     string
	DiscordAvatarURL    string
	CustomWebhookURL    string
	CustomWebhookSecret string
	EmailRecipients     []string
	TelegramBotToken    string
	TelegramChatID      string
	TelegramBaseURL     string

	DedupeTTLSeconds            int
	MaxAttempts                 int
	InitialBackoffMs            int
	MaxBackoffMs                int
	RequestTimeoutSeconds       int
	EmailAttemptTimeoutSeconds  int
	SkipEmailOnInfo             bool
	ReleaseDedupeOnTotalFailure *bool

	EmailSender EmailSender
	DedupStore  DedupStore
	HTTPClient  *http.Client
}

func cloneConfig(cfg Config) Config {
	out := cfg
	out.EmailRecipients = slices.Clone(cfg.EmailRecipients)
	out.ReleaseDedupeOnTotalFailure = cloneBool(cfg.ReleaseDedupeOnTotalFailure)
	return out
}

// Package integrates the disputealerts Dispatcher into a Laravel for Go app.
type Package struct {
	configure  []func(*Config)
	cfg        Config
	dispatcher *Dispatcher
}

// New creates a new disputealerts Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register reads DISPUTE_ALERTS_* environment variables, applies functional
// configuration hooks, constructs the Dispatcher, and registers both *Package
// and *Dispatcher as Laravel services.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	rawRecipients := env.String("DISPUTE_ALERTS_EMAIL_RECIPIENTS", "")
	cfg := Config{
		DiscordWebhookURL:          env.String("DISPUTE_ALERTS_DISCORD_WEBHOOK_URL", ""),
		DiscordUsername:            env.String("DISPUTE_ALERTS_DISCORD_USERNAME", ""),
		DiscordAvatarURL:           env.String("DISPUTE_ALERTS_DISCORD_AVATAR_URL", ""),
		CustomWebhookURL:           env.String("DISPUTE_ALERTS_CUSTOM_WEBHOOK_URL", ""),
		CustomWebhookSecret:        env.String("DISPUTE_ALERTS_CUSTOM_WEBHOOK_SECRET", ""),
		EmailRecipients:            NormalizeRecipients(strings.Split(rawRecipients, ",")),
		TelegramBotToken:           env.String("DISPUTE_ALERTS_TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:             env.String("DISPUTE_ALERTS_TELEGRAM_CHAT_ID", ""),
		DedupeTTLSeconds:           env.Int("DISPUTE_ALERTS_DEDUPE_TTL_SECONDS", int(DefaultDedupeTTL/time.Second)),
		MaxAttempts:                env.Int("DISPUTE_ALERTS_MAX_ATTEMPTS", 3),
		InitialBackoffMs:           env.Int("DISPUTE_ALERTS_INITIAL_BACKOFF_MS", 200),
		MaxBackoffMs:               env.Int("DISPUTE_ALERTS_MAX_BACKOFF_MS", 5000),
		RequestTimeoutSeconds:      env.Int("DISPUTE_ALERTS_REQUEST_TIMEOUT_SECONDS", 5),
		EmailAttemptTimeoutSeconds: env.Int("DISPUTE_ALERTS_EMAIL_ATTEMPT_TIMEOUT_SECONDS", 0),
		SkipEmailOnInfo:            env.Bool("DISPUTE_ALERTS_SKIP_EMAIL_ON_INFO", false),
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	opts := DispatcherOptions{
		Destinations: Destinations{
			DiscordWebhookURL:   cfg.DiscordWebhookURL,
			DiscordUsername:     cfg.DiscordUsername,
			DiscordAvatarURL:    cfg.DiscordAvatarURL,
			CustomWebhookURL:    cfg.CustomWebhookURL,
			CustomWebhookSecret: cfg.CustomWebhookSecret,
			EmailRecipients:     slices.Clone(cfg.EmailRecipients),
			TelegramBotToken:    cfg.TelegramBotToken,
			TelegramChatID:      cfg.TelegramChatID,
		},
		EmailSender:                 cfg.EmailSender,
		DedupStore:                  cfg.DedupStore,
		DedupeTTL:                   time.Duration(cfg.DedupeTTLSeconds) * time.Second,
		ReleaseDedupeOnTotalFailure: cloneBool(cfg.ReleaseDedupeOnTotalFailure),
		SkipEmailOnInfo:             cfg.SkipEmailOnInfo,
		RequestTimeout:              time.Duration(cfg.RequestTimeoutSeconds) * time.Second,
		EmailAttemptTimeout:         time.Duration(cfg.EmailAttemptTimeoutSeconds) * time.Second,
		Retry: RetryPolicy{
			MaxAttempts:    cfg.MaxAttempts,
			InitialBackoff: time.Duration(cfg.InitialBackoffMs) * time.Millisecond,
			MaxBackoff:     time.Duration(cfg.MaxBackoffMs) * time.Millisecond,
		},
		HTTPClient:      cfg.HTTPClient,
		TelegramBaseURL: cfg.TelegramBaseURL,
	}

	p.cfg = cloneConfig(cfg)
	p.dispatcher = NewDispatcher(opts)

	app.Services(p)
	app.Services(p.dispatcher)
	return nil
}

// Dispatcher returns the configured *Dispatcher.
func (p *Package) Dispatcher() *Dispatcher { return p.dispatcher }

// Config returns an isolated snapshot of the active Config.
func (p *Package) Config() Config { return cloneConfig(p.cfg) }

// From retrieves the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// DispatcherFrom retrieves the registered *Dispatcher from ctx.
func DispatcherFrom(ctx context.Context) *Dispatcher {
	return laravel.ServicesOf[*Dispatcher](ctx)
}
