# DoH Guard (`WRK-30`)

- **Course:** `BGT207` — Firewall Solutions
- **Author:** Aydın Arda Demiralp (`@aardademiralp`)
- **Vision Issue:** [keyvanarasteh/workers-lab#105](https://github.com/keyvanarasteh/workers-lab/issues/105)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

---

## Problem & Product Vision

Individuals, home labs, and small teams increasingly rely on encrypted DNS (DNS-over-HTTPS / RFC 8484) across laptops, browsers, and mobile devices, yet traditional sinkholes such as Pi-hole require running and securing a dedicated VPS or always-on appliance.

**DoH Guard** delivers a zero-server, edge-native DNS-over-HTTPS firewall and sinkhole on Cloudflare Workers paired with a standalone Telegram Serverless (`tgcloud`) control plane and Telegram Mini App:

- **RFC 8484 Wire & JSON Filtering:** Accepts `GET`/`POST /m/doh-guard/dns-query` (`application/dns-message`) and `GET /m/doh-guard/resolve` (`application/dns-json`), enforcing strict packet bounds and layered policy rules before any upstream resolution occurs.
- **Layered Policy Engine:** Evaluates queries in deterministic precedence — `Explicit Allowlist → Lockdown Default-Deny → Explicit Blocklist & Strict Tracker Heuristics → Allow` — returning synthetic `0.0.0.0` / `::` (A/AAAA), `NODATA`, or `NXDOMAIN` (`RCODE=3`) responses for blocked domains, or forwarding allowed queries to an allow-listed upstream (`cloudflare-dns.com`).
- **ChatOps Firewall Control & Alert Triage:** Operators manage blocklists, allowlists, firewall modes (`normal`, `strict`, `lockdown`), sinkhole modes (`zero_ip`, `nxdomain`), threat-feed sync, and alert triage directly from Telegram on both Workers and `tgcloud`.
- **Standalone `tgcloud` Mini App:** Provides live firewall status cards (`dohStatus`) and an interactive domain policy simulator (`dohSimulate`) authenticated via Telegram `initData`.

---

## Architecture

```mermaid
flowchart LR
  subgraph CF["Cloudflare Workers Half (workers/)"]
    Client["Client / Browser / Private DNS"] -->|"/m/doh-guard/dns-query or /resolve"| RateLimit["D1 rateLimit() (60 req/60s)"]
    RateLimit -->|"RFC 8484 / JSON Parse"| Policy["Layered Policy Engine + KV Policy Snapshot (doh:policy:v1)"]
    Policy -->|"SINKHOLE / NXDOMAIN"| Sinkhole["Binary 0.0.0.0 / :: / NXDOMAIN Response"]
    Policy -->|"ALLOW"| Upstream["Allow-listed Upstream (cloudflare-dns.com)"]
    Policy --> Logs["D1 doh_query_logs (profile_hash only)"]
    Policy -->|"Throttled high-priority block"| Queue["TASKS Queue (doh_alert, max_retries: 0)"]
    Queue --> TgAdmin["Telegram Admin Alerts + Inline Triage"]
    Cron["Cron (0 */6 * * * & 0 3 * * *)"] -->|"isPublicTarget + Host Allowlist"| Feeds["Curated Threat Feeds -> D1 doh_rules + KV Refresh"]
    Access["Cloudflare Access JWT (GET /m/doh-guard/admin)"] --> AdminView["Access-Guarded Admin Summary"]
  end

  subgraph TG["Telegram Serverless Half (tgcloud/)"]
    TgUser["Telegram User / Admin"] -->|"Commands & Callbacks"| TgBot["tgcloud/lib/config.js + cache.incr() Rate Limit"]
    MiniApp["Standalone Mini App (app/index.html + app.js)"] -->|"tg.Serverless.call"| TgEndpoints["dohStatus & dohSimulate Endpoints"]
    TgBot --> TgDb["sdk/db (users, doh_rules, doh_settings, doh_query_logs, doh_audit_logs, doh_alerts)"]
    TgEndpoints --> TgDb
    TgBot -->|"requireAdmin()"| TgKv["kv (admin:ids)"]
    TgSched["Schedules (15 3 * * * & 30 */6 * * *)"] --> TgTasks["Tasks (setup, doh_alert, sync_feeds, cleanup)"]
    TgTasks --> TgDb
  end
```

---

## Threat Model & Security Controls

| Threat | Implemented Control | Verified By |
|---|---|---|
| **SSRF via threat feeds or upstream DoH** | Workers `feeds.ts` & `upstream.ts` validate every URL with engine `isPublicTarget()`, require `https:` without credentials, enforce `ALLOWED_FEED_HOSTS` / `ALLOWED_UPSTREAM_HOSTS`, and disable redirects (`redirect: 'error'`). `tgcloud/lib/feeds.js` enforces strict regex + host allowlist checks without relying on a global `URL` constructor. | [dns-policy.test.ts](workers/tests/dns-policy.test.ts), [tgcloud.test.mjs](tgcloud/tests/tgcloud.test.mjs) |
| **Unauthorized admin actions or dashboard access** | All rule/mode/sync/audit commands and inline triage callbacks (`doh:allow:`, `doh:lock:`, `doh:ack:`) fail closed behind `guarded(ownerOnly(), ...)` / `isGlobalAdmin()` (Workers) and `requireAdmin()` via `kv` `admin:ids` (`tgcloud`). `GET /m/doh-guard/admin` validates Cloudflare Access JWTs via `verifyAccess()` and optional `ADMIN_EMAILS`, returning `403`/`401` when unconfigured or unauthenticated. | [module.test.ts](workers/tests/module.test.ts), [tgcloud.test.mjs](tgcloud/tests/tgcloud.test.mjs) |
| **Malformed or oversized DNS packets** | `dns.ts` rejects packets `< 12` or `> 512` bytes, `QR=1` responses, non-zero opcodes, `QDCOUNT != 1`, compression pointers in query `QNAME`, invalid labels, and non-IN `QCLASS` with `DnsFormatError` (HTTP `400`). Wrong `POST` `Content-Type` returns `415`. | [dns-policy.test.ts](workers/tests/dns-policy.test.ts), [module.test.ts](workers/tests/module.test.ts) |
| **Cloudflare Free-Tier quota exhaustion & bursts** | DNS queries and Mini App calls perform **zero** KV writes (`CACHE.put` / `kv.set`). Workers uses D1 `rateLimit()` (`60/60s` per anonymized IP hash, `300s` per-domain alert throttle) and guards all KV refreshes in `try/catch`; `tgcloud` uses `cache.incr()`. | [module.test.ts](workers/tests/module.test.ts), [tgcloud.test.mjs](tgcloud/tests/tgcloud.test.mjs) |
| **Stored XSS, HTML injection & Mini App framing abuse** | All untrusted domains, feed names, and user text are escaped with `escapeHtml()`. `tgcloud` Mini App ships strict `Content-Security-Policy` (`default-src 'self'; script-src 'self' https://telegram.org; base-uri 'none'; form-action 'none'`), `Referrer-Policy: no-referrer`, and updates DOM strictly via `textContent`. | [module.test.ts](workers/tests/module.test.ts), [tgcloud.test.mjs](tgcloud/tests/tgcloud.test.mjs), [tgcloud.jsonc](tgcloud/tgcloud.jsonc) |
| **Privacy & KVKK exposure** | Raw client IP addresses are never stored in any table or log; Workers persists only a salted SHA-256 `profile_hash` prefix (`16` hex chars) and `tgcloud` uses a 64-bit FNV-1a digest. `/privacy` documents stored tables and `/forget` deletes user-owned rows. Telemetry is purged after 14 days. | [module.test.ts](workers/tests/module.test.ts), [tgcloud.test.mjs](tgcloud/tests/tgcloud.test.mjs) |

---

## Commands, Endpoints & Serverless Features

### Telegram Commands (Both Workers & `tgcloud`)

- **Built-in engine commands:** `/start`, `/help`, `/privacy`, `/forget` (plus `/whoami`, `/settings`, `/tz`, `/app`, `/link`, `/unlink`, `/cancel`, `/broadcast` on Workers `basics`).
- **Public DoH Guard commands:**
  - `/check <domain>` — Dry-run policy simulation against active rules and mode.
  - `/status` — Shows active firewall mode, sinkhole response type, rule counts, and 24-hour query/block metrics.
  - `/setup` — Prints the DoH resolver endpoints and client configuration guide (plus Mini App overview on `tgcloud`).
- **Admin-only commands** (`ADMIN_CHAT_IDS` on Workers; `kv` `admin:ids` on `tgcloud`):
  - `/block <domain> [category]` — Add/update a subdomain-matching block rule.
  - `/allow <domain>` — Add/update an explicit allowlist override rule.
  - `/unblock <domain>` — Remove a rule for a domain.
  - `/rules [page]` — Paginated list of active policy rules.
  - `/mode <normal|strict|lockdown>` — Switch active firewall enforcement mode.
  - `/sinkhole <zero_ip|nxdomain>` — Switch blocked response format between `0.0.0.0`/`::` and `NXDOMAIN`.
  - `/stats [24h|7d]` — Query totals, block ratio, and top blocked domains.
  - `/sync` — Manually pull curated allow-listed threat feeds and refresh policy state.
  - `/audit` — Display recent admin policy mutations.
- **Admin-guarded inline triage callbacks** (`doh:allow:<alertId>`, `doh:lock:<alertId>`, `doh:ack:<alertId>`): Allowlist the flagged domain, enable `lockdown` mode, or acknowledge the alert.

### HTTP Routes, Mini App Endpoints & Tasks

| Component | Workers (`workers/`) | Telegram Serverless (`tgcloud/`) |
|---|---|---|
| **DoH Wire (RFC 8484)** | `GET` & `POST /m/doh-guard/dns-query` | Handled by Workers edge endpoint |
| **DoH JSON & Dry-Run** | `GET /m/doh-guard/resolve`, `POST /m/doh-guard/api/simulate` | Standalone Mini App policy simulator |
| **Admin Dashboard** | `GET /m/doh-guard/admin` (Cloudflare Access JWT + `ADMIN_EMAILS`) | Admin Bot commands + `/audit` |
| **Mini App Endpoints** | `POST /tg/api/dohStatus`, `POST /tg/api/dohSimulate` | `dohStatus.js`, `dohSimulate.js` (`ctx.initData.user`) |
| **Queue / Async Tasks** | `TASKS` Queue `doh_alert` (`max_retries: 0`) | `tasks/doh_alert.js`, `tasks/setup.js` |
| **Scheduled Jobs** | `0 */6 * * *` (`syncThreatFeeds`), `0 3 * * *` (`cleanup` 14d purge) | `30 */6 * * *` (`sync_feeds`), `15 3 * * *` (`cleanup`) |

---

## Free-Tier Quota Budget

| Quota | Platform Limit | DoH Guard Usage |
|---|---|---|
| **KV Writes (Cloudflare)** | `1,000 / day` | `0` writes per DNS query or Telegram update; `doh:policy:v1` & `doh:feed:meta` refreshed only on admin mutations or 6-hourly sync, guarded by `try/catch`. |
| **Workers CPU Time** | `10 ms / invocation` | Bounded DNS packet parsing (`<= 512 B`), in-memory snapshot evaluation, and bounded feed parsing (`<= 256 KiB`, `4,000` lines, `500` domains). |
| **D1 Queries & Rows** | `50 queries/req`, `100,000 writes/day` | Feed syncs use chunked `db.batch()` (`40` statements/batch); per-client rate limiting uses single-statement `INSERT ... ON CONFLICT ... RETURNING` in `counters`. |
| **Cron Triggers (Cloudflare)** | `5 / account` | Uses `2` crons (`0 3 * * *` and `0 */6 * * *`). |
| **Queues (Cloudflare)** | `10,000 ops/day` | `max_retries: 0` plus `300s` per-domain D1 alert throttle prevents duplicate alert storms. |
| **Telegram Serverless (`tgcloud`)** | `10` queued tasks/run, `64 B` callback data, no secrets | Rate limits use `cache.incr()`; inserts chunked at `25` rows; `inlineKeyboard` enforces `<= 64` UTF-8 bytes; no secrets stored in code or DB. |

---

## Privacy & Data Stored

Consistent with [bot.json](bot.json):

- **Cloudflare Workers D1 & KV:**
  - `doh_rules` (`domain`, `action`, `category`, `match_subdomains`, `created_by`, `created_at`) — custom rules created by a user are deleted on `/forget`.
  - `doh_settings` (`key`, `value`, `updated_by`, `updated_at`) — active firewall mode and sinkhole mode (`updated_by` cleared on `/forget`).
  - `doh_query_logs` (`domain`, `qtype`, `decision`, `matched_rule`, `category`, `profile_hash`, `created_at`) — anonymized telemetry without raw IPs, purged after **14 days** by nightly cleanup.
  - `doh_audit_logs` (`actor_id`, `action`, `target`, `detail`, `created_at`) — admin audit trail; user entries deleted on `/forget`.
  - `doh_alerts` (`domain`, `category`, `status`, `created_at`) — alert triage records; closed alerts older than **14 days** are purged.
  - `CACHE` KV (`doh:policy:v1`, `doh:feed:meta`) — low-churn cached policy snapshot and sync metadata.
- **Telegram Serverless (`tgcloud`) `sdk/db`:**
  - `users`, `doh_rules`, `doh_settings`, `doh_query_logs`, `doh_audit_logs`, `doh_alerts` — `/forget` deletes the user's `users` row, `doh_rules` (`created_by`), `doh_audit_logs` (`actor_id`), and clears `doh_settings.updated_by`; scheduled `cleanup` purges query logs and closed alerts older than 14 days (and inactive users after 180 days).

---

## Deployment & Local Testing

> **Two separate bots required:** Create two distinct bots in `@BotFather` (one for Cloudflare Workers, one with **Serverless** enabled for `tgcloud`). Never commit `.dev.vars`, `.tgcloud/`, tokens, or real 32-hex Cloudflare IDs into git.

### 1. Local Checks & Unit/Integration Tests

Run from the repository root (`workers-lab/`):

```sh
npm install
npm run check          # typecheck + test + validate + scan-secrets (Linux / CI)
npm run typecheck      # tsc -p tsconfig.json
npm run validate       # schema, workspace, and tgcloud validation
npm run scan-secrets   # secret & KVKK scan
node scripts/check-workspaces.mjs
```

To verify the Cloudflare Worker bundle offline without deploying:

```sh
npx wrangler deploy --dry-run --config bots/doh-guard/workers/wrangler.jsonc
```

### 2. Deploy Cloudflare Workers (`bots/doh-guard/workers/`)

Local development:

```sh
cd bots/doh-guard/workers
cp .dev.vars.example .dev.vars
# Populate TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET, and ADMIN_TOKEN in .dev.vars
npm run db:migrate:local
npm run dev
```

Production setup and deploy:

```sh
cd bots/doh-guard/workers
npx wrangler d1 create doh-guard-db
npx wrangler kv namespace create CACHE
npx wrangler queues create doh-guard-tasks
# Configure the generated resource IDs in your local deploy config (keep REPLACE_WITH_* placeholders in PRs)

npx wrangler d1 migrations apply DB --remote
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npm run deploy
```

Register the Telegram webhook and command menus (from repo root):

```sh
npm run setup -- https://<your-worker>.workers.dev bots/doh-guard/workers/.dev.vars
```

*(Optional)* Protect `GET /m/doh-guard/admin` behind Cloudflare Access by creating a Zero Trust Access application on `/m/doh-guard/admin*` and setting `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, and comma-separated `ADMIN_EMAILS` in `wrangler.jsonc` `vars`.

### 3. Deploy Telegram Serverless (`bots/doh-guard/tgcloud/`)

After enabling **Serverless** on your second `@BotFather` bot and running `npm install` at the repository root:

```sh
cd bots/doh-guard/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [<YOUR_TELEGRAM_ID>], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

---

## Limits

- DoH resolution (`dns-query`, `resolve`) runs on the Cloudflare Workers half because Telegram Serverless does not accept arbitrary inbound RFC 8484 HTTP endpoints; the `tgcloud` half mirrors all policy/rule management, threat-feed sync, alert triage, and interactive Mini App simulation.
- Upstream DoH forwarding is restricted to `https://cloudflare-dns.com/dns-query` and threat-feed syncing is restricted to curated allow-listed hosts (`urlhaus.abuse.ch`, `raw.githubusercontent.com`, `pgl.yoyo.org`, `big.oisd.nl`) capped at `256 KiB` / `4,000` lines / `500` domains per feed.
