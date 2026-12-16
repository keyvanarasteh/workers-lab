# Retest Ledger (`WPT-20`)

- **Course:** MYO062 İleri Sızma Testi
- **Author:** Muhammet Eren Çapan (`@Winslowe`)
- **Vision Issue:** [#64](https://github.com/keyvanarasteh/workers-lab/issues/64)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

After an authorized penetration test ends, remediation stalls between PDF reports and ad-hoc re-checks: clients ask *"we fixed it, can you verify?"*, testers lack a tamper-evident baseline-vs-retest hash trail, and security headers or policies (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, strict `CORS`, cookie `Secure`/`HttpOnly` flags, `/.well-known/security.txt`) silently regress weeks later.

**Retest Ledger** provides a scope-gated, 100% passive remediation verifier and signed attestation ledger on Telegram, paired with an authenticated intake route for local `os-lab` VMs.

## Architecture

```mermaid
flowchart LR
  Admin[Admin Tester] -->|Commands & Callbacks| W[Cloudflare Worker]
  OSLab[Local os-lab VM] -->|POST /m/retest-ledger/lab-finding HMAC| W
  W -->|Scope-Gated Passive GET| Target[Authorized Public Target]
  W --> D1[(D1: rl_scope, rl_findings, rl_runs, rl_audit_log)]
  W --> KV[(KV: rl:attest:<id>)]
  W --> Q[Queue: regressionAlert]
  TGC[Telegram Serverless Twin] --> DB[(schema.js + Mini App)]
```

## Rules of Engagement (RoE)

1. **Authorized Scope Only (Fail Closed):** Every target-touching operation (`finding_add`, `retest`, `lab-finding`, scheduled regression watch) verifies that `rl_scope` is non-empty, that the URL passes `isPublicTarget`, and that the hostname matches an entry in `rl_scope`. Empty scope or out-of-scope targets are refused immediately and recorded as `scope_refused`.
2. **Never Touched (100% Passive):** Neither Cloudflare Workers nor `tgcloud` ever performs port scans, brute-force attempts, fuzzing, exploitation payloads, redirect chasing (`redirect: 'manual'`), or traffic floods. Each retest issues at most a single passive HTTP `GET` (`6s` timeout). Active lab tests run exclusively on local `os-lab` VMs.
3. **Confidential Evidence Handling:** All scope lists, findings, retest evidence hashes, and Mini App endpoints are restricted to `ADMIN_CHAT_IDS` / `tgcloud` admin IDs (`adminOnly` / `requireAdmin`). Every target-touching action is written to `rl_audit_log` and deleted by `/forget` or 30-day retention cleanup.

## Commands & Callbacks

| Command | Access | Description |
|---|---|---|
| `/roe` | Public | Display the Rules of Engagement summary |
| `/scope_add <domain> [note]` | Admin | Authorize a public domain in engagement scope |
| `/scope_list` | Admin | List authorized engagement scope domains |
| `/scope_del <domain>` | Admin | Remove a domain from scope |
| `/finding_add <severity> <check> <url> <title>` | Admin | Register a confidential finding (`hsts`, `csp`, `xfo`, `nosniff`, `cors-strict`, `cookie-flags`, `security-txt`) |
| `/findings` | Admin | Paginated confidential findings with `[🔄 Passive Retest]`, `[📜 Attest]`, `[🗑 Delete]` |
| `/retest <id>` | Admin | Run a single passive `GET` (`redirect: 'manual'`) and record SHA-256 evidence |
| `/attest <id>` | Admin | Emit a signed Markdown remediation attestation |
| `/privacy`, `/forget` | Public | Engine privacy notice and complete user record removal |

## Local `os-lab` HMAC Ingest (Workers)

Local `os-lab` Linux/Windows/Android VMs can push passive finding summaries to `POST /m/retest-ledger/lab-finding` signed with `LAB_INGEST_SECRET` (`${ts}.${nonce}.${rawBody}`):

```bash
TS=$(date +%s)
NONCE=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
BODY='{"severity":"high","checkKind":"csp","url":"https://portal.example.com/","title":"Missing CSP"}'
SIG=$(printf '%s.%s.%s' "$TS" "$NONCE" "$BODY" | openssl dgst -sha256 -hmac "$LAB_INGEST_SECRET" | awk '{print $2}')
curl -fsS -X POST "https://YOUR_WORKER/m/retest-ledger/lab-finding" \
  -H "Content-Type: application/json" \
  -H "X-Lab-Timestamp: $TS" -H "X-Lab-Nonce: $NONCE" -H "X-Lab-Signature: $SIG" -d "$BODY"
```

## Data Stored & `/forget`

- **Workers D1:** `rl_scope`, `rl_findings`, `rl_runs`, `rl_nonces`, `rl_audit_log`.
- **Workers KV:** `rl:attest:<id>` cached signed attestation (7d TTL, written only on `/attest`).
- **tgcloud (`schema.js`):** `rl_scope`, `rl_findings`, `rl_runs`, `rl_audit`.
- **`/forget`:** Deletes all scope entries, findings, retest runs, and audit rows associated with the user ID.

## Threat Model & Quota Protections

- **10 Base Security Rules + 5 MYO062 Pentest Rules:** No secrets in git, constant-time HMAC & webhook checks, fail-closed empty/out-of-scope rejection, strict `adminOnly` on all confidential endpoints/callbacks, `isPublicTarget` + `redirect: 'manual'`, full `rl_audit_log`, and per-user rate limits (`rateLimit` in D1 / `cache.incr` in `tgcloud`).
- **Free-Tier Quotas:** Uses 2 cron triggers (`0 3 * * *` and `0 */6 * * *`), stores rate limits in D1 (never KV), catches refused KV writes on `/attest`, caps scheduled sweeps at 5 findings per run, and batches alert delivery (25 chats per queue run).

## Run & Deploy

```bash
# Workers (local)
cd bots/retest-ledger/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev

# Workers (deploy)
npx wrangler d1 migrations apply DB --remote
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put LAB_INGEST_SECRET
npx wrangler deploy

# Telegram Serverless (tgcloud)
cd bots/retest-ledger/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<ID>.tgcloud.ai/" }'
npx tgcloud status
```
