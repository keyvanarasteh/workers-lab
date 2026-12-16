# OOB Canary Catcher (`WPT-02` — MYO062)

> **Author:** Mevlit Kaan Öztürk (`@kkaanozturk`)  
> **Course:** MYO062 — İleri Sızma Testi (Advanced Penetration Testing)  
> **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Vision

During authorized penetration tests (blind SSRF, blind XSS, DNS/HTTP exfiltration checks, or leaked-credential detection in lab environments), testers need a **scope-gated, passive Out-of-Band (OOB) callback catcher and decoy canary token manager** that alerts immediately without running a dedicated VPS.

`oob-canary-catcher` runs on both **Cloudflare Workers** and **Telegram Serverless (`tgcloud`)**, enforcing fail-closed scope checks, hashed forensic metadata capture, one-tap token revocation, and full `/forget` data erasure.

## Architecture

```mermaid
flowchart LR
  Admin["Authorized Tester (Telegram)"] -->|"Commands / Callbacks"| WBot["Cloudflare Worker (@workers-lab/engine)"]
  Lab["Authorized os-lab VM / Target"] -->|"Passive HTTP GET/POST /m/oob-canary-catcher/c/:tokenId"| WBot
  WBot -->|"Scopes, Tokens, Hits, Audit"| D1["Cloudflare D1"]
  WBot -->|"Low-churn active token hint"| KV["Cloudflare KV"]
  WBot -->|"Async alert (max_retries: 0)"| Q["Cloudflare Queues"]
  Q -->|"HTML-escaped alert + Revoke button"| Admin

  Admin -->|"Commands / Mini App"| TG["Telegram Serverless (tgcloud)"]
  TG -->|"SQLite schema.js"| TDB["tgcloud DB"]
  TG -->|"notifyHit + daily cleanup"| TQ["tgcloud Tasks & Cron"]
  TG -->|"dashboard / recordHit endpoints"| MA["Telegram Mini App"]
```

## Rules of Engagement (RoE) — Mandatory MYO062 Compliance

1. **In-Scope Targets:**
   - Only domains, IPv4 addresses, or IPv4 CIDRs explicitly added by the authorized admin via `/scope add <domain|cidr>` (e.g., `lab.example`, `10.10.0.0/16`).
   - **Fail-Closed Guarantee:** If the scope allow-list is empty, **zero** tokens/canaries can be minted and **zero** inbound callbacks are recorded. Any out-of-scope target is rejected immediately and written to `oob_audit_log`.
2. **Out-of-Scope / Never Touched:**
   - **Zero active scanning, port scanning, brute-forcing, exploitation, or outbound flooding** from Cloudflare Workers or `tgcloud`.
   - The HTTP catcher route is strictly passive and only accepts requests for active, unexpired, in-scope tokens.
3. **Evidence Storage, Privacy & Disclosure:**
   - All commands (`/scope`, `/mint`, `/canary`, `/hits`, `/revoke`, `/audit`) and Mini App endpoints are restricted to `ADMIN_CHAT_IDS` (`ownerOnly` / `requireAdmin`).
   - Source IP addresses are never stored verbatim; only a salted 16-char SHA-256 hash (`ip_hash`) is stored. `Authorization` and `Cookie` headers are stripped before storage.
   - All data is automatically purged after **7 days** by nightly cleanup (`0 3 * * *`) and immediately wiped on `/forget`.
4. **Audit Log & Quota Protection:**
   - Every scope change, mint, denial, revoke, and callback hit is recorded in `oob_audit_log`.
   - Per-hit state is written to **D1** (never per-request KV writes) and capped at 200 hits per token to stay well inside Cloudflare Free Plan quotas.

## Commands

| Command | Access | Description |
|---|---|---|
| `/scope add <domain\|cidr>` | Admin | Add an authorized domain, IPv4, or CIDR to scope |
| `/scope del <domain\|cidr>` | Admin | Remove a target from scope |
| `/scope list` | Admin | List current authorized scope |
| `/mint <target> [label]` | Admin | Mint an in-scope OOB callback URL (7-day TTL) |
| `/canary <api_key\|aws_canary\|webhook_token> <target> [label]` | Admin | Generate a decoy canary honeytoken bound to an in-scope target |
| `/hits [token_id]` | Admin | List recent captured interactions with Inspect/Revoke buttons |
| `/revoke <token_id>` | Admin | Immediately deactivate a token or canary |
| `/audit` | Admin | Show recent audit log entries |
| `/privacy`, `/forget`, `/help` | Built-in | Privacy notice, full data wipe, and command help |

## Stored Data

- `oob_scopes`: authorized scope allow-list per admin chat.
- `oob_tokens`: minted OOB URLs & canary decoys with active flag, hit count, and expiry.
- `oob_hits`: minimized forensic hit metadata (method, path, `ip_hash`, truncated UA, sanitized headers, body preview ≤ 400 chars).
- `oob_audit_log`: who/what/target/timestamp audit trail.
- `CACHE` KV (`oob:tok:<token_id>`): optional 24h TTL hint (refused writes are caught gracefully).

## Threat Model

| Threat | Mitigation |
|---|---|
| Unauthorized user minting tokens or reading hits | `ownerOnly()` (Workers) + `requireAdmin()` (`tgcloud` & Mini App endpoints) |
| Testing unauthorized targets | Fail-closed `isTargetInScope()` check on mint AND re-checked on callback ingest |
| Credential leakage in captured callbacks | `sanitizeForensicHeaders()` strips `Authorization` and `Cookie`; raw IPs hashed with SHA-256 |
| HTML/XSS injection via attacker-controlled `User-Agent` or path | Every untrusted field escaped with `escapeHtml()` before Telegram HTML delivery |
| Flood exhausting Cloudflare KV/Queues free tier | No per-hit KV writes; D1 hit cap (`MAX_HITS_PER_TOKEN = 200`); `max_retries: 0` on Queue |

## Running & Deploying

### Cloudflare Workers
```bash
# From repo root
npm install --no-package-lock
npm run check

# Configure D1, KV, Queue IDs in bots/oob-canary-catcher/workers/wrangler.jsonc
npx wrangler d1 migrations apply <D1_NAME> --remote -c bots/oob-canary-catcher/workers/wrangler.jsonc
npx wrangler secret put BOT_TOKEN -c bots/oob-canary-catcher/workers/wrangler.jsonc
npx wrangler secret put WEBHOOK_SECRET -c bots/oob-canary-catcher/workers/wrangler.jsonc
npx wrangler secret put ADMIN_TOKEN -c bots/oob-canary-catcher/workers/wrangler.jsonc
npx wrangler deploy -c bots/oob-canary-catcher/workers/wrangler.jsonc
```

### Telegram Serverless (`tgcloud`)
```bash
cd bots/oob-canary-catcher/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

Or run locally while on the Telegram Serverless waitlist:
```bash
# From repo root (after creating bots/oob-canary-catcher/tgcloud/.dev.vars.local)
npm run dev:tgcloud -- oob-canary-catcher
```

## Proof Video

- **Demo & Proof Video (Drive):** https://drive.google.com/file/d/1caARp8deCRRYD0mv_rPQYtyscSckxyzu/view?usp=sharing

