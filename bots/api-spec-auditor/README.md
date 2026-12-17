# API Spec Auditor (`WPT-20`)

- **Course:** MYO062 — İleri Sızma Testi (Advanced Penetration Testing)
- **Author:** Rauf Fatih Kaya (`@RFKaya`)
- **Platforms:** Cloudflare Workers (`bots/api-spec-auditor/workers/`) + Telegram Serverless (`bots/api-spec-auditor/tgcloud/`)
- **Vision Proposal:** https://github.com/keyvanarasteh/workers-lab/issues/80

---

## Problem & Users

During authorized API penetration tests, teams frequently receive large **OpenAPI 3.x / Swagger 2.0** specifications and **GraphQL SDL / Introspection** schemas covering dozens or hundreds of endpoints. Manually verifying which operations lack authentication (`security: []`), expose privileged admin routes, accept mass-assignment properties (`role`, `isAdmin`, `permissions`), leak sensitive response fields (`passwordHash`, `apiKey`, `refreshToken`), omit pagination bounds, or silently introduce unprotected endpoints in newer releases is slow and error-prone.

**API Spec Auditor** gives pentesters and security engineers a **scope-gated, 100% passive** Telegram bot + Mini App studio to:
1. Enforce a **fail-closed scope allow-list** before touching any remote specification URL.
2. Audit **OpenAPI 3.x**, **Swagger 2.0**, **GraphQL Introspection JSON**, and **GraphQL SDL** passively against **12 deterministic OWASP API Security Top 10 (2023)** rules.
3. Track **SHA-256 versioned snapshots** and surface **Spec Drift Diffs** (newly added unauthenticated routes, removed auth schemes, newly exposed sensitive response fields).
4. Triage confidential findings via inline buttons or the interactive Mini App and export **sanitized Markdown pentest reports**.

---

## Architecture

```mermaid
flowchart LR
  User["Authorized Pentester (Telegram / Mini App)"] -->|"Webhook (secret_token) / tma initData"| Workers["Cloudflare Worker (@workers-lab/engine)"]
  User -->|"Telegram Updates / tg.Serverless.call"| TgCloud["Telegram Serverless (tgcloud)"]

  subgraph CF["Cloudflare Workers Half (20p)"]
    Workers --> ScopeW["Fail-Closed Scope & SSRF Gate"]
    ScopeW -->|"Single Passive GET (manual redirect, <=512KB)"| SpecUrl["Allow-Listed Spec URL"]
    Workers --> AuditorW["Passive OWASP API Top 10 & Drift Engine"]
    AuditorW --> D1[("D1: scopes, specs, snapshots, findings, audit_log")]
    AuditorW -->|"Critical/High or Drift"| Queue["Cloudflare Queue (max_retries=0)"]
    Queue -->|"Flood-controlled alert"| AdminCF["ADMIN_CHAT_IDS"]
    CronW["Cron (0 */12 * * *)"] -->|"Drift Watch + 30d Purge"| AuditorW
    Workers -->|"On-demand /report only (try/catch)"| KV["KV CACHE (1h TTL)"]
  end

  subgraph TG["Telegram Serverless Half (20p)"]
    TgCloud --> ScopeT["Fail-Closed Pure-JS Scope & SSRF Gate"]
    ScopeT -->|"Single Passive GET"| SpecUrl
    TgCloud --> AuditorT["Pure-JS SHA-256 & OWASP API Top 10 Engine"]
    AuditorT --> Sqlite[("schema.js SQLite (5 tables)")]
    AuditorT -->|"tasks.enqueue('alert')"| AlertTask["tasks/alert.js"]
    SchedT["Schedules (driftCheck 12h + cleanup 03:15 UTC)"] --> AuditorT
    TgCloud --> MiniApp["Static Mini App (app/index.html, strict CSP)"]
  end
```

---

## Rules of Engagement (RoE) — MYO062 Mandatory Policy

1. **What Targets Are In Scope:**
   - Offline pasted OpenAPI 3.x / Swagger 2.0 JSON or GraphQL SDL/introspection documents supplied directly by an authorized admin (zero network traffic).
   - Remote specification URLs whose hostname explicitly matches an entry in the engagement's `asa_scopes` allow-list (`domain.tld` or `*.domain.tld`) **and** passes the public-target SSRF check (`isPublicTarget` / `isPublicHost`).
2. **What Is Never Touched (Strict Non-Goals):**
   - **Empty Scope = Zero Remote Operations (Fail-Closed):** If `asa_scopes` is empty, every remote `/spec_add`, `/audit <url>`, Mini App URL audit, and scheduled drift check is refused immediately and logged as `scope_refused`.
   - **Zero Active Exploitation from the Cloud:** No port scanning, brute-forcing, credential stuffing, fuzzing, endpoint crawling, or exploit payloads ever run from Cloudflare Workers or `tgcloud`.
   - **No Private/Internal Networks & No Redirect Chasing:** Loopback (`127.0.0.1`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local metadata (`169.254.169.254`), `.local`/`.internal` hostnames, URLs with embedded credentials, and HTTP 3xx redirects (`redirect: 'manual'`) are always rejected.
3. **How Findings Are Stored, Protected & Reported:**
   - All scopes, specs, snapshots, findings, audit logs, inline triage callbacks, and Mini App endpoints are **strictly admin-only** (`ownerOnly()` / `ADMIN_CHAT_IDS` on Workers; `requireAdmin()` / `kv['admin:ids']` on `tgcloud`).
   - Only SHA-256 digests and sanitized metadata are persisted — raw API credentials or tokens are never stored or echoed.
   - `/forget` permanently deletes all 5 tables for the user; scheduled retention cleanup purges findings, snapshots, and audit logs older than 30 days.

---

## Passive OWASP API Security Top 10 (2023) Rule Catalog

| Rule ID | OWASP Category | Severity | Passive Signal Detected |
|---|---|---|---|
| `API1-BOLA-PARAM` | API1:2023 BOLA | Critical / High / Medium | Direct object ID path parameters (`{id}`, `{userId}`, `{accountId}`) with integer/sequential schemas or mutating methods |
| `API2-NO-AUTH` | API2:2023 Broken Auth | Critical / High | Mutating or sensitive endpoints missing `security` or overriding global auth with `security: []`, or GraphQL mutations lacking `@auth` |
| `API2-WEAK-AUTH` | API2:2023 Broken Auth | High | HTTP Basic auth or `apiKey` transmitted in URL query string (`in: "query"`) |
| `API3-MASS-ASSIGN` | API3:2023 BOPLA | High | Privileged writable properties (`role`, `isAdmin`, `permissions`, `balance`, `ownerId`) in request bodies or GraphQL `input` types without `readOnly: true` |
| `API3-EXCESSIVE-DATA` | API3:2023 BOPLA | High | Sensitive fields (`passwordHash`, `apiKey`, `refreshToken`, `secret`, `privateKey`, `ssn`) exposed in 2xx response schemas or GraphQL return types |
| `API4-NO-PAGINATION` | API4:2023 Resource Consumption | Medium | Collection `GET` endpoints or GraphQL list queries without `limit`/`page`/`cursor`/`first` bounds |
| `API4-UNBOUNDED-INPUT` | API4:2023 Resource Consumption | Low | Mutating request bodies with multiple string/array fields lacking `maxLength`/`maxItems` |
| `API5-ADMIN-BFLA` | API5:2023 Broken Function Level Auth | Critical | Admin/internal/debug/export routes (`/admin`, `/internal`, `/debug`, `/metrics`) or destructive GraphQL mutations lacking explicit auth |
| `API8-INSECURE-SERVER` | API8:2023 Misconfiguration | High | Plaintext `http://` server URL or Swagger 2.0 `http` scheme |
| `API8-GQL-INTROSPECTION` | API8:2023 Misconfiguration | Medium | GraphQL `__schema` introspection payload ingested (prompts production hardening verification) |
| `API9-DEPRECATED-ACTIVE` | API9:2023 Improper Inventory | Medium | Operations or GraphQL fields marked `deprecated: true` / `@deprecated` still exposed |
| `API9-LEGACY-VERSION` | API9:2023 Improper Inventory | Low | Multiple major API versions (`/v1/`, `/v2/`) coexisting in the same spec |

---

## Data Stored & `/forget` Guarantee

| Store | Purpose | Retention / Wipe |
|---|---|---|
| `asa_scopes` | Authorized engagement domain patterns (`owner_id`, `pattern`, `note`) | Deleted on `/forget` |
| `asa_specs` | Registered spec names, allow-listed URLs, last SHA-256 hash | Deleted on `/forget` |
| `asa_snapshots` | Normalized endpoint inventory & SHA-256 digests for drift diffing | Deleted on `/forget` & 30-day cleanup |
| `asa_findings` | Confidential OWASP API Top 10 findings & triage status | Deleted on `/forget` & 30-day cleanup |
| `asa_audit_log` | Target-touching & admin audit trail (`actor_id`, `action`, `target`, `outcome`, `created_at`) | Deleted on `/forget` & 30-day cleanup |
| KV `asa:report:<owner>:<spec>` | On-demand sanitized Markdown report cache (Workers only) | 1-hour TTL; never written per request |

---

## Threat Model

- **Unauthorized Access to Pentest Findings:** Every command (except public `/roe`), inline callback, and Mini App endpoint is gated behind `ownerOnly()` / `ADMIN_CHAT_IDS` (Workers) or `requireAdmin()` / `kv['admin:ids']` (`tgcloud`). Mini App identity is proven strictly via signed Telegram `initData` or verified web sessions.
- **SSRF & Out-of-Scope Abuse:** Enforced fail-closed via `validateInScopeUrl` (syntax + no credentials + `isPublicTarget`/`isPublicHost` + non-empty allow-list + `redirect: 'manual'` + 6s timeout + 512 KB cap). Refused attempts are audited (`scope_refused`).
- **Webhook Spoofing & Replay:** Handled by `@workers-lab/engine` constant-time `secret_token` verification and D1 `seen_updates` de-duplication.
- **XSS / HTML Injection from Untrusted Specs:** Every spec field rendered into Telegram messages is escaped with `escapeHtml`; the Mini App enforces a strict CSP (`default-src 'self'`, no inline scripts/styles) and renders exclusively with `textContent`.
- **Cloudflare Free-Plan Quota Protection:** Zero per-request or per-cron KV writes (state, rate limits, and dedup live in D1); on-demand `/report` KV writes catch refused writes cleanly; Queues use `max_retries: 0` with flood-control backoff; cron runs once every 12 hours (`0 */12 * * *`).

---

## Run, Test & Deploy

### Deployment status (2026-12-17)

- [Cloudflare Workers bot](https://t.me/rfkaya_api_spec_workers_bot) is live. The Telegram webhook, `/roe`, empty-scope refusal and the Studio OpenAPI and GraphQL demos were verified.
- Telegram Serverless account is on the BotFather Serverless beta waitlist (see [upstream issue #47](https://github.com/keyvanarasteh/workers-lab/issues/47)), so the `tgcloud` half uses the official local Telegram runner (`npm run dev:tgcloud -- api-spec-auditor`) per `CONTRIBUTING.md`.

### Local Verification
```bash
# From repo root:
npm run check
npx wrangler deploy --dry-run -c bots/api-spec-auditor/workers/wrangler.jsonc
```

### Cloudflare Workers (`bots/api-spec-auditor/workers/`)
```bash
cd bots/api-spec-auditor/workers
cp .dev.vars.example .dev.vars
# Fill TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET, ADMIN_TOKEN in .dev.vars (never commit)
npx wrangler d1 create api-spec-auditor-db
npx wrangler kv namespace create api-spec-auditor-cache
npx wrangler queues create api-spec-auditor-tasks
# Use wrangler.local.jsonc in this directory with the real bindings and vars.
# First add /bots/api-spec-auditor/workers/wrangler.local.jsonc to .git/info/exclude.
npx wrangler d1 migrations apply DB --remote --config wrangler.local.jsonc
npx wrangler deploy --config wrangler.local.jsonc --secrets-file .dev.vars

# From the workers-lab repository root:
npm run setup -- https://<worker>.workers.dev bots/api-spec-auditor/workers/.dev.vars
```
> Keep the committed config on placeholders. Put the deployed URL, bot username and numeric admin ID in the local config. Keep credentials in the ignored `.dev.vars` file.

### Telegram Serverless (`bots/api-spec-auditor/tgcloud/`)
```bash
# Cloud deploy (when Serverless access is enabled):
cd bots/api-spec-auditor/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status

# Local runner (while on the Telegram Serverless waitlist):
# Fill bots/api-spec-auditor/tgcloud/.dev.vars.local with BOT_TOKEN, TEST_USER_ID, LOCAL_ADMIN=0|1
npm run dev:tgcloud -- api-spec-auditor
```

---

## Limits & Non-Goals

- Passive spec auditing analyzes declared OpenAPI 3.x / Swagger 2.0 JSON and GraphQL SDL/introspection schemas; it does not replace manual dynamic authorization testing on authorized local `os-lab` VMs.
- Full YAML OpenAPI files should be converted to JSON before pasting (or fetched as JSON from an allow-listed endpoint); specs are bounded at 512 KB (14 KB for direct Mini App POST payloads on Workers).
- Scheduled drift checks run every 12 hours (`0 */12 * * *`) to stay safely within free-plan quotas.
