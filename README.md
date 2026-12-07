# laravel-go-dispute-alerts

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-dispute-alerts.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-dispute-alerts)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Multi-channel urgent chargeback, dispute, high-risk transaction, and refund alert dispatcher for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-dispute-alerts
```

## Features

- **Multi-channel fan-out:** Pluggable `EmailSender`, rich Discord embeds with severity colors (`urgent` crimson, `warning` amber, `info` blue), HMAC-SHA256 signed custom webhooks, and optional Telegram Bot API delivery.
- **Provider helpers:** Built-in `FromPolar` and `FromPaddle` normalizers plus provider-agnostic `Alert` payloads (plain text, HTML-escaped `<pre>`, structured embed fields, and deterministic deduplication keys).
- **Exponential backoff retries:** Automatically retries network errors, HTTP `408`/`429` (honoring `Retry-After`), and `5xx` responses without retrying permanent `4xx` failures.
- **Per-channel partial failure reporting:** Dispatches channels concurrently and returns a full `DispatchReport` plus `*PartialFailureError` when one channel fails while others succeed.
- **Atomic deduplication:** Thread-safe `MemoryDedupStore` (or custom `DedupStore`) suppresses duplicate webhook deliveries, while releasing keys automatically if every enabled channel fails so retries recover cleanly.
- **Laravel for Go integration:** First-class `laravel.Package` reading `DISPUTE_ALERTS_*` environment variables and registering `*Dispatcher` into the service container.

## Quick Start

```go
package main

import (
	"context"
	"log"

	disputealerts "github.com/kitze/laravel-go-dispute-alerts"
)

func main() {
	dispatcher := disputealerts.NewDispatcher(disputealerts.DispatcherOptions{
		Destinations: disputealerts.Destinations{
			DiscordWebhookURL:   "https://discord.com/api/webhooks/...",
			CustomWebhookURL:    "https://ops.example.com/hooks/disputes",
			CustomWebhookSecret: "whsec_your_signing_secret",
			EmailRecipients:     []string{"ops@example.com"},
		},
		EmailSender: disputealerts.EmailSenderFunc(func(ctx context.Context, msg disputealerts.EmailMessage) error {
			// Wire your mailer (Resend, Plunk, SMTP, etc.)
			return nil
		}),
	})

	amount := int64(4900)
	report, err := dispatcher.Dispatch(context.Background(), disputealerts.FromPolar(disputealerts.PolarInput{
		EventType:     "dispute.created",
		DisputeID:     "dp_01J...",
		OrderID:       "ord_01J...",
		ProjectName:   "MyApp",
		CustomerEmail: "buyer@example.com",
		AmountCents:   &amount,
		Currency:      "USD",
		Reason:        "fraudulent",
		Status:        "needs_response",
	}))
	if err != nil {
		log.Printf("partial or full failure (sent=%d): %v", report.SentCount(), err)
	}
}
```

## Laravel for Go Integration

Register the package in `bootstrap/app.go`:

```go
package bootstrap

import (
	"context"

	disputealerts "github.com/kitze/laravel-go-dispute-alerts"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			disputealerts.New(func(cfg *disputealerts.Config) {
				cfg.EmailSender = disputealerts.EmailSenderFunc(func(ctx context.Context, msg disputealerts.EmailMessage) error {
					return sendTransactionalEmail(ctx, msg)
				})
			}),
		},
	}
}

// Retrieve inside any route handler or webhook worker:
// dispatcher := disputealerts.DispatcherFrom(r.Context())
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DISPUTE_ALERTS_DISCORD_WEBHOOK_URL` | `""` | Discord webhook URL for severity-colored embeds |
| `DISPUTE_ALERTS_DISCORD_USERNAME` | `""` | Optional Discord webhook username override |
| `DISPUTE_ALERTS_DISCORD_AVATAR_URL` | `""` | Optional Discord webhook avatar URL |
| `DISPUTE_ALERTS_CUSTOM_WEBHOOK_URL` | `""` | Custom JSON webhook endpoint |
| `DISPUTE_ALERTS_CUSTOM_WEBHOOK_SECRET` | `""` | HMAC-SHA256 signing secret (`X-Dispute-Alert-Signature: v1=<hex>`) |
| `DISPUTE_ALERTS_EMAIL_RECIPIENTS` | `""` | Comma-separated alert email recipients |
| `DISPUTE_ALERTS_TELEGRAM_BOT_TOKEN` | `""` | Optional Telegram bot token |
| `DISPUTE_ALERTS_TELEGRAM_CHAT_ID` | `""` | Optional Telegram chat ID |
| `DISPUTE_ALERTS_DEDUPE_TTL_SECONDS` | `86400` | Deduplication window in seconds |
| `DISPUTE_ALERTS_MAX_ATTEMPTS` | `3` | Maximum attempts per channel |
| `DISPUTE_ALERTS_INITIAL_BACKOFF_MS` | `200` | Initial retry delay in milliseconds |
| `DISPUTE_ALERTS_MAX_BACKOFF_MS` | `5000` | Maximum retry delay in milliseconds |
| `DISPUTE_ALERTS_REQUEST_TIMEOUT_SECONDS` | `5` | Per-attempt HTTP request timeout |
| `DISPUTE_ALERTS_SKIP_EMAIL_ON_INFO` | `false` | Suppress emails for `info` severity alerts |

## API Overview

- **Payloads & Providers:** `Alert`, `Payload`, `BuildPayload`, `FromPolar`, `FromPaddle`, `BuildPolarDashboardURL`, `InferSeverity`, `BuildDiscordWebhookBody`
- **Dispatching:** `Dispatcher`, `NewDispatcher`, `Dispatch`, `DispatchWithDestinations`, `DispatchReport`, `ChannelResult`, `PartialFailureError`, `RetryPolicy`
- **Email & Deduplication:** `EmailSender`, `EmailSenderFunc`, `EmailMessage`, `NormalizeRecipients`, `DedupStore`, `MemoryDedupStore`, `NewMemoryDedupStore`
- **Webhook Signing:** `SignWebhook`, `VerifyWebhookSignature`, `HeaderWebhookTimestamp`, `HeaderWebhookSignature`, `HeaderWebhookID`
- **Laravel Package:** `New`, `Package`, `Config`, `From`, `DispatcherFrom`

## Verification

```bash
gofmt -l .
go vet ./...
go test -count=1 -race ./...
```

## License

MIT © 2026 Kitze. See [LICENSE](LICENSE).
