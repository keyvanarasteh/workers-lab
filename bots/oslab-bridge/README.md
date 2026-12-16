# os-lab Telemetry Bridge (`WPT-07`)

- **Course:** MYO062 (İleri Sızma Testi)
- **Author:** Batuhan Seydi Çelik (`@Bthn-celik`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Users

During local mobile and host penetration testing labs (`os-lab` Linux, Windows, and Android VMs), running MobSF static analyses and VM job pipelines produces scattered logs across isolated lab machines. Lab operators need a secure, passive, fail-closed bridge that accepts only HMAC-SHA256 authenticated telemetry summaries from authorized local VMs, stores sanitized findings in D1/SQLite, and enables fast Telegram triage without exposing raw binaries, PII, or active scanning capabilities in the cloud.

## Architecture

```mermaid
flowchart LR
  VM["Local os-lab VMs (Linux / Windows / Android)"] -->|POST /m/oslab-bridge/ingest HMAC-SHA256| Worker["Cloudflare Worker (@workers-lab/engine)"]
  Worker -->|Scope-first + Replay check| KV["CACHE KV (oslab:nonce, oslab:latest)"]
  Worker -->|Persist sanitized run + audit log| D1["D1 (oslab_runs, oslab_audit_log)"]
  Worker -->|Enqueue notify_run| Queue["TASKS Queue (max_retries: 0)"]
  Queue -->|Escaped HTML + Triage Buttons| TG["Telegram Admin Chat (ADMIN_CHAT_IDS)"]
  TG -->|/runs, /run, /scope, triage:*| Worker
  App["tgcloud Mini App & /high_risk"] --> TGCloud["Telegram Serverless (tgcloud/)"]
```

## Rules of Engagement (RoE)

This project strictly enforces all MYO062 pentest scope rules:

1. **In-Scope Targets (Authorized Lab Only):**
   - Only local `os-lab` virtual machines explicitly listed in `ALLOWED_SCOPE` (Workers env var) or `scope:allowed` (tgcloud KV), such as `oslab-linux-01`, `oslab-win-01`, and `oslab-android-01`.
   - If `ALLOWED_SCOPE` / `scope:allowed` is empty or unset, the bridge **fails closed** and rejects every ingest request with `HTTP 403`.
   - Any payload whose `vm_id` or `target` is not in the allow-list is rejected with `HTTP 403` and recorded in `oslab_audit_log`.
2. **Never Touched (Zero Active Cloud Scanning):**
   - Neither Cloudflare Workers nor Telegram Serverless (`tgcloud`) ever performs port scanning, brute-force, exploitation, outbound probing, or traffic generation against any host or public IP.
   - All active lab analysis happens strictly inside isolated local `os-lab` VMs; the bridge only receives passive JSON summaries and job lifecycle events (`started` / `finished` / `failed`).
3. **Evidence Handling, Privacy & Reporting:**
   - Raw binaries (`binary`, `apk_base64`, `raw_file`) and PII are rejected at ingestion (`HTTP 400`). Only sanitized metadata, SHA-256 artifact digests, MobSF scores, and finding counts are persisted.
   - All Telegram commands (`/runs`, `/run`, `/scope`, `/high_risk`), inline triage callbacks (`İncelendi`, `Kritik İşaretle`, `Sil`), and Mini App endpoints are restricted to `ADMIN_CHAT_IDS`.
   - Every target-touching ingest and triage action is logged to `oslab_audit_log`, rate-limited per VM, auto-expired after 14 days, and permanently wiped by `/forget`.

## Commands & Triage Actions

- `/runs` *(admin)* — list the latest 10 VM job and MobSF static-scan summaries.
- `/run <run_id>` *(admin)* — inspect a specific run with inline triage buttons (`İncelendi`, `Kritik İşaretle`, `Sil`).
- `/scope` *(admin)* — display the active `ALLOWED_SCOPE` allow-list or warn if fail-closed.
- `/high_risk` *(admin, tgcloud)* — filter high-risk MobSF findings (`high_count > 0`, `security_score < 50`, or `critical`).
- `/privacy` & `/forget` — disclose stored tables/keys and permanently delete all runs, audit logs, and cached summaries.

## Data Stored

- `oslab_runs` (D1 / `tgcloud/schema.js`): `run_id`, `vm_id`, `platform`, `event_type`, `status`, `app_name`, `artifact_sha256`, `security_score`, `high_count`, `medium_count`, `low_count`, `summary`, `triage_status`, `triaged_by`, `created_at` (14-day retention, deleted by `/forget`).
- `oslab_audit_log` (D1 / `tgcloud/schema.js`): `actor`, `action`, `target`, `outcome`, `detail`, `created_at` (14-day retention, deleted by `/forget`).
- `CACHE` KV / `tgcloud` cache: `oslab:nonce:<nonce>` (10-minute replay-protection TTL) and `oslab:latest` (1-hour summary cache, deleted by `/forget`).

## Threat Model & Security Controls

- **Fail-Closed Scope Enforcement:** Empty `ALLOWED_SCOPE` immediately returns `403`. Out-of-scope VMs/targets return `403` and log `denied_scope`.
- **HMAC-SHA256 + Replay Protection:** Every `/m/oslab-bridge/ingest` request requires `X-Oslab-Timestamp` (±300s window), `X-Oslab-Nonce` (KV replay check -> `409`), and constant-time verified `X-Oslab-Signature` (`401` on mismatch).
- **XSS / HTML Injection Prevention:** All untrusted telemetry fields are escaped with `escapeHtml()` in Telegram messages and rendered strictly via `textContent` in the Mini App under a strict CSP.
- **Quota Safety (Cloudflare Free Plan):** Per-VM rate limiting uses D1 `oslab_audit_log` rather than per-request KV counters; KV writes are only performed after HMAC + scope validation and wrapped in `try/catch`.

## Run & Deploy

### Cloudflare Workers (`workers/`)

```bash
cd bots/oslab-bridge/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev
```

Deploy secrets and worker:

```bash
wrangler secret put TELEGRAM_BOT_TOKEN
wrangler secret put TELEGRAM_WEBHOOK_SECRET
wrangler secret put ADMIN_TOKEN
wrangler secret put TELEMETRY_HMAC_SECRET
npm run deploy
```

### Send Sample Telemetry from a Local os-lab VM

```bash
export OSLAB_BRIDGE_URL="http://127.0.0.1:8787"
export TELEMETRY_HMAC_SECRET="REPLACE_WITH_TELEMETRY_HMAC_SECRET"
python3 bots/oslab-bridge/scripts/send_telemetry.py \
  --vm-id oslab-android-01 \
  --platform android \
  --event-type mobsf_static \
  --status finished \
  --app-name demo-lab.apk \
  --security-score 42 \
  --high 3 --medium 4 --low 2
```

### Telegram Serverless (`tgcloud/`)

```bash
cd bots/oslab-bridge/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], scopeAllowed: ["oslab-linux-01","oslab-win-01","oslab-android-01"] }'
```

> **Note (BotFather Serverless Waitlist):** All `tgcloud` commands, HMAC/scope ingestion, triage callbacks, Mini App endpoints, and `/forget` cleanup are fully tested locally via `workers-engine-tgcloud/testing` mock SDK (`npm test`).

## Limits

- Maximum telemetry payload size: 16 KB (metadata only; no raw binary/APK uploads).
- Ingestion rate limit: 30 events/minute per VM ID (tracked in D1 `oslab_audit_log`).
- Retention window: 14 days via nightly cleanup cron (`0 3 * * *` / `15 3 * * *`).
