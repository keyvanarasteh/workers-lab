# Public Repo Secret-Leak Sentinel & Signed Relay (`WRK-11`)

- **Course:** BGT207 (Güvenlik Duvarı Çözümleri)
- **Author:** Batuhan Seydi Çelik (`@Bthn-celik`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

Accidental commits of API keys, cloud credentials, private keys, or bot tokens to public GitHub repositories are exploited within minutes by automated scanners. `secret-leak-sentinel` monitors public repository push events, detects common secret patterns in added diff lines, redacts matched values before persistence, and delivers interactive Telegram alerts through an authenticated Service Binding relay.

## Architecture

```mermaid
flowchart LR
  GH["GitHub Push Webhook"] -->|"HMAC-SHA256 + Delivery ID"| WH["POST /m/secret-leak-sentinel/webhooks/github"]
  WH -->|"Replay check (24h TTL)"| KV[(Cloudflare KV CACHE)]
  WH -->|"Enqueue scan_push (202)"| Q[(Cloudflare Queues TASKS)]
  Q -->|"Consume up to 5 commits"| SCAN["scanPushTask + scanner.ts"]
  SCAN -->|"Store masked alert"| D1[(Cloudflare D1 DB)]
  SCAN -->|"Service Binding RELAY (ts + nonce + HMAC)"| RELAY["POST /m/secret-leak-sentinel/relay"]
  RELAY -->|"Nonce replay check (10m TTL)"| KV
  RELAY -->|"HTML alert + inline buttons"| TG["Telegram Subscribed Chats"]
```

## Endpoints & Commands

### Workers HTTP Routes
- `POST /m/secret-leak-sentinel/webhooks/github` — Verifies `X-Hub-Signature-256` (constant-time HMAC-SHA256, `401` on mismatch), rejects replayed `X-GitHub-Delivery` IDs via KV (`409`), rejects private repositories (`403`), and enqueues `scan_push` to `TASKS` (`202`).
- `POST /m/secret-leak-sentinel/relay` — Internal Service Binding (`RELAY`) target. Verifies `x-relay-timestamp` (±300s window), `x-relay-nonce`, and `x-relay-signature` (`401` on invalid/expired), blocks replayed nonces via KV (`409`), updates `relayed_at` in D1, and sends Telegram alerts with inline callback buttons (`Acknowledge`, `False Positive`, `Revoke Checklist`).
- `POST /tg/api/alerts` — Mini App endpoint returning the latest 20 masked alerts from D1.

### Telegram Commands & Callbacks
- `/status` — Shows total alerts, open alerts, and subscribed chat count.
- `/alerts` — Lists the 5 most recent alerts with quick `Ack` and `False Positive` buttons.
- `/subscribe` *(admin only)* — Subscribes the current chat to secret-leak alerts.
- `/unsubscribe` *(admin only)* — Unsubscribes the current chat from alerts.
- `/privacy` & `/forget` — Built-in engine commands reporting stored data and deleting user subscriptions.
- Inline callbacks: `sentinel:ack:<id>`, `sentinel:fp:<id>`, `sentinel:revoke:<id>`.
- `tgcloud/` companion bot also provides `/scan <snippet>`, `/status`, `/alerts`, and inline `Acknowledge` / `False Positive` callbacks.

## Data Stored

- **D1 `sentinel_alerts`**: Alert ID, delivery ID, repo, branch, commit SHA/URL, author, rule ID, severity, file path, **masked match only** (`first4...last4`), status, timestamps. Purged after 30 days by nightly `cleanup` cron (`0 3 * * *`).
- **D1 `sentinel_subscribers`**: Subscribed `chat_id` and timestamp. Deleted on `/forget` or `/unsubscribe`.
- **KV `CACHE`**: `sentinel:delivery:<id>` (24h TTL) and `sentinel:nonce:<nonce>` (10m TTL) for replay protection only.
- **tgcloud `users` & `alerts`**: Telegram user ID, first name, and masked manual-scan alerts. Deleted on `/forget` (`forget:confirm`) and stale users purged by `tasks/cleanup.js`.

## Threat Model

- **Webhook authentication**: Constant-time HMAC-SHA256 verification of `X-Hub-Signature-256` against `GITHUB_WEBHOOK_SECRET`.
- **Scope enforcement**: Private repositories (`repository.private === true`) are rejected with `403`.
- **Replay protection**: GitHub delivery IDs and internal relay nonces are tracked in KV with TTLs; duplicate deliveries/nonces return `409`.
- **Signed internal relay**: Service Binding requests carry timestamp + nonce + HMAC-SHA256 (`RELAY_SIGNING_SECRET`) with a 300-second clock-skew window.
- **Zero raw secret storage**: Matched secrets are redacted via `maskSecret()` before writing to D1 or sending to Telegram.
- **Quota safety**: KV writes are wrapped in `tryPut()` so free-tier KV write refusals do not crash the Worker; payloads are capped at 512 KB and scans at 5 commits per push.

## Setup, Run & Deploy

### Cloudflare Workers (`workers/`)
```bash
cd bots/secret-leak-sentinel/workers
cp .dev.vars.example .dev.vars
# Fill TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET, ADMIN_TOKEN, GITHUB_WEBHOOK_SECRET, RELAY_SIGNING_SECRET in .dev.vars
npm run dev
```

Before deploying to Cloudflare, replace `REPLACE_WITH_*` placeholders in a local deployment config or set secrets via `wrangler secret put`:
```bash
npx wrangler d1 migrations apply REPLACE_WITH_D1_NAME --remote -c bots/secret-leak-sentinel/workers/wrangler.jsonc
npx wrangler deploy --dry-run -c bots/secret-leak-sentinel/workers/wrangler.jsonc
```

### Telegram Serverless (`tgcloud/`)
```bash
cd bots/secret-leak-sentinel/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID] }'
```

## Tests & Verification

Run all repository checks (TypeScript typecheck, Workers & tgcloud unit tests, schema validation, and secret scanning) from the repository root:
```bash
npm run check
npx wrangler deploy --dry-run -c bots/secret-leak-sentinel/workers/wrangler.jsonc
```

## Limits

- Only public GitHub repositories are in scope; private repos are rejected with `403`.
- Up to 5 commits per push event are scanned to stay within Cloudflare Workers free-tier subrequest limits.
- Regex-based detection may produce false positives on synthetic strings; operators can triage via the `False Positive` inline button.
