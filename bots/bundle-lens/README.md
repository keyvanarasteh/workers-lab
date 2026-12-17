# BundleLens (`WPT-20`)

- **Course:** MYO062 — İleri Sızma Testi (`WPT-20`, Vision Issue `#106`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

**BundleLens** is a scope-gated, passive client-side JavaScript bundle auditor and SHA-256 drift monitor built on both `@workers-lab/engine` (Cloudflare Workers) and Telegram Serverless (`tgcloud`).

---

## Vision & Problem Statement

Modern web front-ends ship hundreds of kilobytes of compiled JavaScript bundles and source maps to browsers. During rapid deployments, teams frequently leak high-entropy API keys, leave `.js.map` files (along with full `sourcesContent`) publicly reachable, introduce unsafe DOM-XSS sinks (`innerHTML`, `eval`, `postMessage(..., '*')`), or push silent bundle changes without security visibility.

**Who uses it:** Authorized penetration testers and AppSec engineers running scoped client-side assessments.

**Why a multi-feature system:** BundleLens is not a single-command URL wrapper—it integrates:
1. A **fail-closed scope allow-list** (`bl_scope` / `scopes`) enforced before every HTTP request and redirect hop.
2. A **passive bounded fetcher** (`redirect: 'manual'`, max 2 hops, 256 KB cap, 5 s timeout).
3. A **static JS analyzer** combining Shannon entropy (`>= 4.2`, length `>= 20`), structured secret pattern rules with immediate masking, 10 passive DOM-XSS sink rules, and sourcemap inspection without storing `sourcesContent`.
4. **Scheduled SHA-256 drift tracking** (`0 */6 * * *`) fanned out asynchronously through Queues (`TASKS` / `tasks.enqueue`) with KV deduplication and Telegram flood-control backoff.
5. An **admin-only Mini App `summary` endpoint**, inline target management callbacks, 30-day automatic retention cleanup (`0 3 * * *`), `/privacy` + `/forget`, and an immutable-style target audit log (`/audit`).

---

## Architecture

```mermaid
flowchart LR
  User["Admin User (Telegram)"] -->|"Commands & bl: Callbacks"| WBot["Workers (@workers-lab/engine: ownerOnly + D1 rateLimit)"]
  User -->|"Commands & bl: Callbacks"| TBot["tgcloud (handlers/: requireAdmin + cache.incr)"]

  WBot --> WScope["Scope & Passive Fetcher (redirect:manual, 256KB)"]
  TBot --> TScope["Pure-JS Scope, SHA-256 & Fetcher"]

  WScope --> WAna["Analyzer (Entropy, DOM-XSS, Sourcemap, SHA-256)"]
  TScope --> TAna["Pure-JS Analyzer (Entropy, DOM-XSS, Sourcemap)"]

  WAna --> WD1[("D1: bl_scope, bl_targets, bl_findings, bl_audit_log")]
  TAna --> TDB[("schema.js: scopes, targets, findings, auditLogs")]

  WCron["Cron (0 */6 * * *)"] -->|"Batch 25"| WQueue["TASKS Queue (max_retries: 0)"]
  WQueue -->|"scan_target + KV dedup (try/catch)"| WAlert["alert_drift -> Telegram"]

  TCron["Schedule (checkDrift 0 */6 * * *)"] -->|"<=10 enqueues/run"| TTask["tasks/scanTarget (429 retry)"]
  TTask -->|"cache.add 24h dedup"| TAlert["Telegram Drift Alert"]

  MiniApp["Mini App (app/index.html, textContent)"] -->|"POST /tg/api/summary or /api/summary"| EP["Admin-only summary Endpoint"]
```

---

## Commands & Workflow

All BundleLens commands are restricted to configured bot admins (`ownerOnly()` on Workers via `ADMIN_CHAT_IDS`; `requireAdmin()` on `tgcloud` via `kv` `admin:ids`). Built-in engine commands (`/start`, `/help`, `/privacy`, `/forget`) remain available.

| Command | Role | Description |
|---|---|---|
| `/scope list \| add <domain\|*.domain> \| rm <domain>` | Admin | Manage authorized target domains / wildcard subdomains |
| `/scan <https://...>` | Admin | Run an immediate passive JS bundle + sourcemap scan (rate-limited: 5/min) |
| `/watch <https://...>` | Admin | Run baseline scan and register bundle for 6-hour SHA-256 drift tracking |
| `/unwatch <target_id\|url>` | Admin | Stop watching a target and delete its associated findings |
| `/targets` | Admin | List watched bundles with inline `Scan`, `Findings`, and `Unwatch` buttons |
| `/findings [target_id]` | Admin | Paginated list of masked secrets, DOM-XSS sinks, and exposed sourcemaps |
| `/audit` | Admin | Show the latest 15 target-touching actions (`actor`, `action`, `target`, `outcome`) |
| `/privacy` | All | Declare stored tables, retention window, and zero-raw-secret guarantees |
| `/forget` | All | Confirm and delete all user/chat records across BundleLens & engine tables |
| Mini App `summary` | Admin | Authenticated dashboard showing counts, watched targets, and masked findings |

---

## Rules of Engagement & Security Controls (MYO062)

BundleLens obeys all 10 base security rules and all 5 MYO062 pentest rules:

1. **Scope First (Fail-Closed):**
   - If `bl_scope` / `scopes` is empty, **every** `/scan`, `/watch`, callback rescan, and cron scan is refused immediately (`Scope allow-list is empty (fail-closed)`).
   - Wildcard rules (`*.example.com`) strictly match subdomains only (never `evil-example.com`). Private/internal scope entries (`localhost`, `.local`, `.internal`, `.lan`, IP literals) are refused.
2. **Passive-Only Analysis:**
   - **In scope:** Publicly reachable HTTP(S) JavaScript bundles and their linked `.js.map` files belonging to authorized scope domains.
   - **Never touched:** No port scanning, directory brute-forcing, credential stuffing, active XSS/SQLi payloads, or POST/PUT mutations against targets. Only passive `GET` requests are issued.
3. **SSRF & Resource Bounds:**
   - Both runtimes validate every URL before fetching (`isPublicTarget`, loopback/RFC1918/CGNAT/link-local/metadata `169.254.169.254`/IPv6 ULA/obfuscated IP blocking, no embedded `@` credentials).
   - Uses `redirect: 'manual'` (max 2 hops), re-running scope and SSRF validation on every `Location` header before following.
   - Responses are truncated at **256 KB** with a **5-second** timeout (`AbortSignal.timeout(5000)` on Workers).
4. **Zero-Raw-Secret & Safe Output Policy:**
   - High-entropy strings (`H >= 4.2`, length `>= 20`) and structured token matches are masked in memory immediately (`abcd…yz [len=40, H=4.6]`); PEM headers are replaced with `[REDACTED_PRIVATE_KEY_BLOCK]`. Raw secret values never enter D1, SQLite, KV, logs, or Telegram messages.
   - Sourcemaps are summarized solely for `version`, `sourceCount`, first 5 source paths, and boolean presence of `sourcesContent`; actual `sourcesContent` code is never stored or printed.
   - All external text is sanitized with `escapeHtml()`, and the `tgcloud` Mini App renders solely via `textContent`.
5. **Private Evidence & Audit Trail:**
   - Every command, `bl:` callback, and `summary` endpoint verifies global admin identity.
   - Every scope change, allowed/denied/rate-limited scan, watch, unwatch, and cron scan is logged in `bl_audit_log` / `auditLogs` with a deterministic anonymized actor reference (`u:<8-hex>` SHA-256 prefix, never raw user IDs).

---

## Threat Model & Abuse Cases

| Scenario | Bot Behavior |
|---|---|
| **Empty scope or out-of-scope URL** (`/scan https://other.org/app.js`) | Rejected fail-closed before any `fetch()`, logged in audit log as `denied:...` |
| **SSRF / redirect to internal IP** (`127.0.0.1`, `169.254.169.254`, `302 -> http://127.0.0.1/...`) | Initial target and every `Location` hop validated; blocked before request with `SSRF guard` error |
| **Unauthorized user** calls `/scope`, `/scan`, `bl:scan:`, or `summary` endpoint | Refused (`ownerOnly()` / `requireAdmin()` / HTTP `403` / `EndpointError FORBIDDEN`); zero DB mutations |
| **Oversized (>256 KB) or slow bundle** | Streamed/truncated cleanly at 256 KB and aborted after 5 s timeout to protect 10 ms CPU budget |
| **Cloudflare KV daily write quota refused** | `tryPutKv()` catches `CACHE.put()` exceptions, logs warning, and continues D1-anchored drift alerting |
| **Telegram `429 Too Many Requests` during drift alert** | Catches `retryAfter` / `parameters.retry_after` and re-enqueues the alert task with matching delay |

---

## Data Stored, Retention & Privacy

- **Tables (`workers/` D1 & `tgcloud/` `schema.js`):**
  - `bl_scope` / `scopes`: authorized domain patterns, `added_by`, `created_at`.
  - `bl_targets` / `targets`: `chat_id`, normalized `url`, `host`, `last_sha256`, `last_size`, `last_status`, `sourcemap_url`, `sourcemap_exposed`, `drift_count`, `last_scanned_at`, `created_at`.
  - `bl_findings` / `findings`: `target_id`, `chat_id`, `url`, `category`, `rule_id`, `severity`, `line_no`, **`masked_preview` only**, `created_at`.
  - `bl_audit_log` / `auditLogs`: anonymized `actor_id` (`u:<8-hex>` SHA-256 prefix), `chat_id`, `action`, `target`, `outcome`, `created_at`.
- **KV (`CACHE` / `cache`):** `bl:drift:<target>:<hashPrefix>` (24h TTL drift alert deduplication; `tgcloud` also uses `cache.incr` for 60 s rate limits).
- **Retention & `/forget`:** Nightly cleanup (`0 3 * * *`) deletes `bl_findings` and `bl_audit_log` older than **30 days**. `/forget` removes all user/chat records across all 4 tables without throwing on empty data.

---

## Free-Tier Quotas & Limits

- **Zero per-request KV writes:** Update dedup (`seen_updates`), rate limits (`counters` / `cache.incr`, 5 scans/min), and scan state live in D1 / `tgcloud` DB.
- **Guarded KV usage:** Workers uses `CACHE` only for 24h drift alert dedup wrapped in `try/catch`.
- **Bounded scheduling & queues:** Drift checks run every 6 hours (`0 */6 * * *`, 4 runs/day). Workers cron fans out in batches of 25 via `TASKS` (`max_retries: 0`) instead of fetching inside the cron handler. `tgcloud` `checkDrift` enqueues at most 9 `scanTarget` tasks + 1 `checkDrift` cursor task (strictly `<= 10` enqueues/run).
- **Per-chat & per-scan caps:** Max **100** scope entries, max **20** watched targets per chat, max **256 KB** per bundle/map, and max **25** recorded findings per scan to stay comfortably below Cloudflare's 10 ms CPU and 50 subrequest caps.

---

## Local Development & Deployment

### Cloudflare Workers (`bots/bundle-lens/workers/`)

```sh
cd bots/bundle-lens/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev
```

Deploy to Cloudflare:

```sh
npx wrangler d1 migrations apply DB --remote --config bots/bundle-lens/workers/wrangler.jsonc
npx wrangler secret put TELEGRAM_BOT_TOKEN --config bots/bundle-lens/workers/wrangler.jsonc
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET --config bots/bundle-lens/workers/wrangler.jsonc
npx wrangler secret put ADMIN_TOKEN --config bots/bundle-lens/workers/wrangler.jsonc
npx wrangler deploy --config bots/bundle-lens/workers/wrangler.jsonc
npm run setup -- https://<your-worker>.workers.dev bots/bundle-lens/workers/.dev.vars
```

### Telegram Serverless (`bots/bundle-lens/tgcloud/`)

```sh
cd bots/bundle-lens/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

#### Waitlist / Local Runner (`npm run dev:tgcloud`)

Create `bots/bundle-lens/tgcloud/.dev.vars.local` (git-ignored) with a dedicated test bot token (`BOT_TOKEN`), numeric Telegram user ID (`TEST_USER_ID`), and `LOCAL_ADMIN=0` (to demonstrate unauthorized refusal) or `LOCAL_ADMIN=1` (for admin testing), then run from the repo root:

```sh
npm run dev:tgcloud -- bundle-lens
```
