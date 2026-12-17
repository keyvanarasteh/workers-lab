# Attack Path Forge (`WPT-20`)

- **Course:** MYO062 (Advanced Penetration Testing / İleri Sızma Testi)
- **Author:** Baha Furkan Yıldız (`@bfurkanyildiz`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Users

During authorized penetration testing in local `os-lab` (Linux / Windows / Android) environments, passive findings and pivot opportunities are often scattered across disconnected tool outputs. **Attack Path Forge** ingests sanitized, passive node-to-node relationship summaries from local lab VMs or admin commands, enforces a **Fail-Closed** scope allow-list, maps each step to **MITRE ATT&CK** tactics, reconstructs multi-hop attack chains (`A → B → C`), and alerts authorized admins when high-severity or chained paths emerge.

## Architecture

```mermaid
flowchart LR
  Lab["Local os-lab VM Agent (passive JSON summary)"] -->|"POST /m/attack-path-forge/ingest (HMAC-SHA256)"| Worker["Cloudflare Worker (@workers-lab/engine)"]
  TG["Admin Telegram Chat / Mini App"] -->|"Webhook / Signed initData"| Worker
  Worker -->|"Fail-Closed Scope + Graph + Audit"| D1["D1 (apf_scope, apf_edges, apf_audit)"]
  Worker -->|"Low-churn summary (guarded)"| KV["CACHE KV (apf:summary)"]
  Worker -->|"High/Critical or Multi-Hop Alert"| Queue["TASKS Queue (max_retries: 0)"]
  Queue -->|"chain_alert"| TG
  Cron["Cron (0 3 * * *)"] -->|"30d Retention Cleanup"| D1

  TG2["Second Telegram Bot / Mini App"] -->|"Serverless"| TGC["tgcloud (schema.js + tasks + endpoints + Mini App)"]
```

## Rules of Engagement (RoE) — Mandatory MYO062 Scope Policy

1. **In-Scope Targets Only (Fail-Closed):**
   - Only explicitly registered local lab CIDRs (`/16`–`/32`), single lab IPs (e.g. `10.10.0.0/24`, `192.168.56.0/24`), or authorized lab hostnames (`*.oslab.local`) in `apf_scope` are accepted.
   - When `apf_scope` is **empty**, **zero** target operations succeed; every `/scope_check`, `/edge_add`, `/chains <host>`, and `/ingest` request is immediately refused (`BLOCKED`) and recorded in `apf_audit`.
2. **Never Touched (Strictly Out of Scope):**
   - No public internet targets, no third-party domains/IPs, no overly broad CIDRs (`0.0.0.0/0`, `/8`), and no active scanning, port probing, brute-forcing, or exploitation from Cloudflare Workers or `tgcloud`.
   - Cloudflare Workers and `tgcloud` perform **zero** outbound network probes against targets. Active testing happens exclusively inside the student's isolated local `os-lab` VMs; only sanitized passive edge summaries are sent to the bot.
3. **Confidential Findings, Audit Trail & Wipe:**
   - Scope management, edges, chains, audit logs, and the Mini App `graph` endpoint are strictly `adminOnly` / `requireAdmin`.
   - Every target-touching action (`allow` or `deny`) is logged to `apf_audit` (`actor_id`, `action`, `target`, `decision`, `reason`, `created_at`).
   - `/forget` immediately deletes all records created by the user across `apf_scope`, `apf_edges`, and `apf_audit`. Nightly retention cleanup (`0 3 * * *` / `15 3 * * *`) purges records older than 30 days.

## Commands

| Command | Access | Description |
|---|---|---|
| `/start`, `/help` | All | Show bot overview and available commands |
| `/privacy` | All | Show stored tables/keys and retention policy |
| `/forget` | All | Delete all stored data belonging to your account |
| `/scope_check <ip\|host>` | All | Check if a target is inside the authorized lab scope (demonstrates both `IN SCOPE` and `BLOCKED`) |
| `/scope` | Admin | List currently authorized lab scope entries |
| `/scope_add <cidr\|ip\|host> [label]` | Admin | Add an authorized lab CIDR (`/16`–`/32`), IP, or hostname |
| `/scope_del <target>` | Admin | Remove a target from the allow-list |
| `/edge_add <src> <dst> <T-ID> <severity> <summary>` | Admin | Record an in-scope passive lab attack edge and enqueue alert if high/critical or multi-hop |
| `/edges` | Admin | List recent edges with inline triage buttons (`Verify`, `FP`, `Del`) |
| `/chains [host]` | Admin | Reconstruct and rank multi-hop MITRE ATT&CK chains |
| `/audit [limit]` | Admin | Inspect recent allow/deny audit log entries |

### Quick Demo Flow (Allowed + Blocked Cases)

1. **Blocked (Empty Scope / Fail-Closed):** `/scope_check 10.10.0.5` → `BLOCKED (Out of Scope): Scope allow-list is empty (fail-closed).`
2. **Add Authorized Lab Scope:** `/scope_add 10.10.0.0/24 os-lab-internal`
3. **Allowed Case:** `/scope_check 10.10.0.5` → `IN SCOPE — 10.10.0.5 (Matched CIDR 10.10.0.0/24)`
4. **Blocked (Out-of-Scope Target):** `/edge_add 10.10.0.5 8.8.8.8 T1021.002 high Out of scope test` → `Blocked (target out of scope)`
5. **In-Scope Multi-Hop Chain:**
   - `/edge_add 10.10.0.5 10.10.0.10 T1078 medium Valid lab credential reuse`
   - `/edge_add 10.10.0.10 10.10.0.20 T1021.002 critical SMB lateral movement to DC`
   - `/chains` → correlates `10.10.0.5 → 10.10.0.10 → 10.10.0.20` and triggers async queue alert.
6. **Audit & Wipe:** `/audit` shows every `ALLOW` and `DENY` decision; `/forget` wipes user data.

## Data Stored

- `apf_scope` — authorized lab targets (`target`, `kind`, `label`, `added_by`, `created_at`).
- `apf_edges` — sanitized passive lab edges (`id`, `owner_id`, `src`, `dst`, `technique`, `tactic`, `severity`, `status`, `note`, `created_at`). Never stores credentials or raw exploit payloads.
- `apf_audit` — audit trail (`actor_id`, `action`, `target`, `decision`, `reason`, `created_at`).
- `CACHE` KV key `apf:summary` — aggregate counts only (24h TTL, written only on nightly cleanup with `try/catch`).

## Threat Model & Security Controls

- **Webhook & Ingest Authentication:** Telegram webhook verified via constant-time `TELEGRAM_WEBHOOK_SECRET`; local `os-lab` ingest (`POST /m/attack-path-forge/ingest`) verified via HMAC-SHA256 (`X-APF-Signature` + `safeEqual`) and fails closed when `INGEST_SECRET` is unset.
- **No Active Cloud Scanning / SSRF:** Zero outbound `fetch()` calls to user-supplied targets.
- **XSS / HTML Injection:** All user and ingest fields are escaped via `escapeHtml()` in Telegram messages and rendered strictly with `textContent` in the Mini App under strict CSP.
- **Free-Tier Quota Safety:** All state, scope, audit logs, and rate limits live in D1 (Workers) and `schema.js` + `cache.incr()` (`tgcloud`). Zero per-request KV writes; KV summary write is guarded with `try/catch`.

## Run & Deploy

### Cloudflare Workers (`workers/`)

```bash
cd bots/attack-path-forge/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev
```

Deploy (after replacing `REPLACE_WITH_*` IDs in `wrangler.jsonc` locally or via Wrangler):

```bash
wrangler secret put TELEGRAM_BOT_TOKEN
wrangler secret put TELEGRAM_WEBHOOK_SECRET
wrangler secret put ADMIN_TOKEN
wrangler secret put INGEST_SECRET
npm run db:migrate:remote
npm run deploy
```

### Telegram Serverless (`tgcloud/`)

Local runner (compatible with `LOCAL_ADMIN=1`):

```bash
# Create bots/attack-path-forge/tgcloud/.dev.vars.local (git-ignored) with:
# BOT_TOKEN=...
# TEST_USER_ID=...
# LOCAL_ADMIN=1
npm run dev:tgcloud -- attack-path-forge
```

Cloud deploy (use a **second**, separate Telegram bot token):

```bash
cd bots/attack-path-forge/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ "adminIds": [YOUR_TELEGRAM_ID] }'
npx tgcloud status
```

## Limits

- Chain correlation caps traversal at 5 hops and 100 active edges per query to stay well under Cloudflare's 10 ms CPU budget.
- `tgcloud` has no secret environment bindings, so HMAC `os-lab` webhook ingest lives exclusively on Cloudflare Workers (`POST /m/attack-path-forge/ingest`).
