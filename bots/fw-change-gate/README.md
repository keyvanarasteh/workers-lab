# Firewall Change Gate (`WRK-30`)

- **Course:** BGT207 — Güvenlik Duvarı Çözümleri (Firewall Solutions)
- **Author:** Rauf Fatih Kaya (`@RFKaya`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)
- **Vision Issue:** https://github.com/keyvanarasteh/workers-lab/issues/83

## Problem

In firewall administration, security incidents frequently stem from **unreviewed rule changes** and **forgotten temporary exceptions** ("open port 22/3389 for 2 hours" remaining open indefinitely). Chat-based approvals lack deterministic risk scoring, dual-control (four-eyes) enforcement, automatic TTL expiry alerts, and ready-to-run rollback commands.

**Firewall Change Gate (`fw-change-gate`)** provides an end-to-end change-control gate across both Cloudflare Workers and Telegram Serverless (`tgcloud`):

1. **Deterministic Fail-Closed Risk Linter:** Parses `key=value`, UFW shorthand, or JSON rule proposals offline (zero external network calls) and scores risk `0–100` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) across `FCG-001`–`FCG-008`.
2. **Fail-Closed Zone Allow-List:** Proposals referencing unconfigured or empty zone pairs are refused immediately and logged as `zone_refused`.
3. **Four-Eyes Approval:** `HIGH` and `CRITICAL` changes require **two distinct admin approvals** when multiple admins are configured (requesters cannot self-approve).
4. **TTL Expiry Sweep & Vendor Rollback CLI:** Every temporary rule carries a `1h–168h` TTL. Scheduled `0 */2 * * *` sweeps mark expired rules, emit at-most-once rollback alerts, and generate UFW, `nftables`, and FortiGate CLI rollback snippets.
5. **Interactive Mini App (*Firewall Change Gate Console*) & Signed CI Ingest:** Admin-gated Mini App on both platforms plus an HMAC-SHA256 verified `POST /m/fw-change-gate/ingest` route on Workers.

## Architecture

```mermaid
flowchart LR
  TG["Telegram User / Admin"] -->|"Webhook (secret_token)"| W["Cloudflare Workers (fw-change-gate)"]
  TG -->|"Bot API Webhook"| T["Telegram Serverless (tgcloud)"]
  CI["CI / GitOps Pipeline"] -->|"POST /m/fw-change-gate/ingest (HMAC-SHA256)"| W
  MA["Mini App: Firewall Change Gate Console"] -->|"POST /tg/api/*"| W
  MA -->|"tg.Serverless.call (initData)"| T

  W --> L["Deterministic Risk Linter (FCG-001..008)"]
  T --> L

  W --> D1[("D1: fcg_zones, fcg_requests, fcg_findings, fcg_approvals, fcg_audit_log")]
  W --> KV[("KV: fcg:report:<id> (on-demand 1h TTL)")]
  W --> Q["Queues (max_retries=0): High-Risk & TTL Alerts"]
  CRON["Cron (0 */2 * * *)"] --> W

  T --> SQL[("tgcloud SQLite schema.js")]
  T --> TKV[("sdk/kv + sdk/cache.incr")]
  TSCH["tgcloud Schedule (0 */2 * * *)"] --> T
```

## Risk Linter Matrix

| Code | Check | Severity | Score |
|---|---|---|---:|
| `FCG-001` | Source or destination zone missing from allow-list *(blocks `/propose`)* | `CRITICAL` | Refused |
| `FCG-002` | `0.0.0.0/0` or `::/0` source exposing sensitive management/DB ports (`22, 23, 3389, 445, 3306, 5432, 6379, 27017, 9200`) | `CRITICAL` | +75 |
| `FCG-003` | `any -> any`, wildcard port (`any`/`*`), or `proto=any` allow rule | `CRITICAL` | +75 |
| `FCG-004` | Edge allow rule on `tcp/80` or `tcp/443` without `waf=true` | `HIGH` | +50 |
| `FCG-005` | Edge perimeter uses `reject` instead of `drop` | `MEDIUM` | +25 |
| `FCG-006` | Missing TTL or TTL > `72h` on allow rule | `MEDIUM` | +25 |
| `FCG-007` | Missing or weak justification (`< 12` chars or generic terms) | `LOW` | +10 |
| `FCG-008` | Broad CIDR (`IPv4 /<16`, `IPv6 /<48`) targeting `mgmt` zone or sensitive port | `HIGH` | +50 |

## Commands, Mini App & Signed Ingest

- `/policy` *(public)* — Change-control policy, risk rubric, four-eyes & TTL limits.
- `/lint <rule>` *(public, rate-limited, zero persistence)* — Instant dry-run risk analysis.
- `/zone_add <name> <cidr> <edge|dmz|internal|mgmt>`, `/zone_list`, `/zone_del <name>` *(admin-only)*.
- `/propose <rule>` *(admin-only)* — Submit change proposal with SHA-256 digest & inline `[Approve]` / `[Reject]` / `[Rollback]` buttons.
- `/pending`, `/active`, `/expiring` *(admin-only)* — Manage pending tickets, active rules (`[Revoke Now]`), and overdue rules.
- `/rollback <id>` *(admin-only)* — Generate UFW, `nftables`, and FortiGate rollback CLI commands + sanitized Markdown report.
- `/auditlog` *(admin-only)* — View recent immutable change-control events.
- `/privacy`, `/forget` — Built-in data disclosure and complete deletion of stored user/change records.
- **Workers Signed Ingest (`POST /m/fw-change-gate/ingest`):** Requires `INGEST_HMAC_SECRET`, `X-FCG-Timestamp` (±300s replay window), and `X-FCG-Signature: sha256=<hmac(secret, ts + "." + body)>`.

## Data Stored

- **Cloudflare D1 / `tgcloud` SQLite:** `fcg_zones`, `fcg_requests` (SHA-256 rule hash, rule metadata, TTL, status), `fcg_findings`, `fcg_approvals`, `fcg_audit_log`.
- **Cloudflare KV (`CACHE`):** On-demand cached Markdown rollback reports (`fcg:report:<id>:<status>`, 1h TTL, zero per-request KV writes, guarded by `try/catch`).
- **Retention & Wipe:** Closed tickets (`rejected`, `revoked`, `expired`) and audit logs older than 30 days are purged by scheduled sweeps; `/forget` (`forget:confirm`) immediately deletes all user-owned zones, requests, findings, approvals, and audit records.

## Threat Model

1. **Secrets & Logs:** Bot tokens, webhook secrets, `ADMIN_TOKEN`, and `INGEST_HMAC_SECRET` live only in `.dev.vars` / Wrangler secrets / `.tgcloud` and are never logged or committed (`npm run scan-secrets`).
2. **Webhook & Ingest Authentication:** Telegram webhooks use constant-time `secret_token` verification; `/ingest` uses constant-time `safeEqual` HMAC-SHA256 verification + 300s replay protection.
3. **Fail-Closed Authorization:** Empty `ADMIN_CHAT_IDS` or `admin:ids` denies all admin commands, callbacks, and Mini App admin endpoints (`adminOnly`, `requireAdmin`). Unknown zones refuse proposals immediately.
4. **Four-Eyes Integrity:** Requesters cannot self-approve `HIGH`/`CRITICAL` proposals when multiple admins are configured (`four_eyes_blocked` audited).
5. **Zero Outbound Scanning:** All rule parsing and linting runs strictly offline without outbound HTTP/socket calls.
6. **Output Escaping:** All user-supplied rule strings and reasons pass through `escapeHtml` (Telegram) or `textContent` (Mini App DOM) under strict CSP (`script-src 'self' https://telegram.org`).

## Run & Deploy

### Deployment status (2026-12-17)

- [Cloudflare Workers bot](https://t.me/rfkaya_fcg_workers_bot) is live (`https://workers-lab-fw-change-gate.rauf-kaya65.workers.dev/`). The Telegram webhook, `/policy`, `/lint`, fail-closed zone refusal, `/zone_add`, `/propose`, Queue alerts, and the *Firewall Change Gate Console* Mini App were verified.
- Telegram Serverless account is on the BotFather Serverless beta waitlist (see [upstream issue #47](https://github.com/keyvanarasteh/workers-lab/issues/47)), so the `tgcloud` half uses the official local Telegram runner (`npm run dev:tgcloud -- fw-change-gate`) per `CONTRIBUTING.md`.

```bash
# Run all checks (typecheck, unit tests, validate, scan-secrets)
npm run check

# Workers local dev & dry-run
cd bots/fw-change-gate/workers
cp .dev.vars.example .dev.vars
npx wrangler deploy --dry-run

# tgcloud deploy (when Serverless access is enabled)
cd bots/fw-change-gate/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<ID>.tgcloud.ai/" }'

# tgcloud local runner (while on the Telegram Serverless waitlist)
# Fill bots/fw-change-gate/tgcloud/.dev.vars.local with BOT_TOKEN, TEST_USER_ID, LOCAL_ADMIN=0|1
npm run dev:tgcloud -- fw-change-gate
```

## Limits & Free-Tier Compliance

- **Zero per-request KV writes:** Only `/rollback` writes an on-demand 1h report cache inside `try/catch`.
- **Cron budget:** Uses `0 */2 * * *` (12 runs/day) alongside `0 3 * * *` nightly cleanup, well within Cloudflare's 5-trigger limit and 10 ms CPU cap.
- **At-most-once alerts:** Workers Queues use `max_retries: 0` with `Retry-After` backoff; `tgcloud` tasks cap queued alerts per sweep at 8.
