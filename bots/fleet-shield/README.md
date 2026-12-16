# Fleet Shield (`WRK-30`)

- **Course:** BGT207 Firewall Solutions
- **Author:** Muhammet Eren Çapan (`@Winslowe`)
- **Vision Issue:** [#62](https://github.com/keyvanarasteh/workers-lab/issues/62)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

Small server fleets (student labs, homelabs, multi-VPS setups) run independent `fail2ban` / `UFW` instances. When server A blocks an attacker IP, the same IP keeps brute-forcing servers B and C because nothing connects them, bans never expire automatically, and there is no central audit trail.

**Fleet Shield** turns Telegram into a closed-loop firewall control plane:
1. **Detect:** Agents report ban events over an HMAC-SHA256 authenticated ingest endpoint (or admins simulate/report via `/report`).
2. **Correlate:** A background queue correlates the same IP across distinct servers within 24 hours.
3. **Decide:** Admins receive one alert with inline buttons (`[🌍 Ban everywhere 24h]`, `[⏳ 7 days]`, `[✅ Ignore]`, `[🛡 Allow-list]`) or manage bans in the Mini App.
4. **Enforce:** Approved bans are published as a signed, per-agent blocklist (`GET /m/fleet-shield/blocklist` with `ETag`) that every server pulls and applies.
5. **Expire & Audit:** Cron/scheduled sweeps expire old bans automatically, protected ranges cannot be banned, and every action is recorded in the audit log.

## Architecture

```mermaid
flowchart LR
  HostA[Server A fail2ban/cron] -->|POST /m/fleet-shield/ingest HMAC| W[Cloudflare Worker]
  HostB[Server B fail2ban/cron] -->|GET /m/fleet-shield/blocklist ETag| W
  W --> D1[(D1: agents, events, bans, allowlist, audit)]
  W --> KV[(KV: fs:blocklist snapshot)]
  W --> Q[Queue: correlateIp / fleetAlert]
  Q --> TG[Telegram Admin Chat]
  TG -->|Callbacks / Commands / Mini App| W
  TGC[Telegram Serverless Twin] --> DB[(schema.js + Mini App)]
```

## Commands & Callbacks

| Command | Access | Description |
|---|---|---|
| `/servers` | Public | List registered servers, heartbeat status, and 24h event count |
| `/agent_add <name>` | Admin | Register a server and display its one-time HMAC key (Workers) |
| `/agent_del <name>` | Admin | Remove a registered server and its replay nonces |
| `/report <server> <ip> [jail]` | Admin | Record a server ban event and trigger cross-server correlation |
| `/bans` | Public | Paginated list of active fleet bans with remaining TTL (`🔓 Unban` for admins) |
| `/ban <ip\|cidr> [ttl] [reason]` | Admin | Ban an IP or bounded CIDR (`5m`–`30d`, max `/24` IPv4 / `/48` IPv6) |
| `/unban <ip\|cidr>` | Admin | Remove an active ban and refresh the blocklist snapshot |
| `/allow [<ip\|cidr> [note] \| del <cidr>]` | Admin | Manage protected allow-list ranges (never bannable) |
| `/digest` | Public | 24-hour fleet security summary |
| `/privacy`, `/forget` | Public | Built-in engine privacy disclosure and user data removal/anonymization |

## Agent HMAC Protocol (Workers)

Every `POST /m/fleet-shield/ingest` and `GET /m/fleet-shield/blocklist` request requires:
- `X-Fleet-Agent: <server-slug>`
- `X-Fleet-Timestamp: <unix-seconds>` (rejected if drift > 300s)
- `X-Fleet-Nonce: <random-8..64-chars>` (single-use in `fs_nonces`, 401 on replay)
- `X-Fleet-Signature: <hex-hmac-sha256>` over `${timestamp}.${nonce}.${rawBody}` (or `${timestamp}.${nonce}.GET:/m/fleet-shield/blocklist` for GET)

Example `fail2ban` / cron curl snippet:
```bash
TS=$(date +%s)
NONCE=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
BODY='{"ip":"203.0.113.55","jail":"sshd"}'
SIG=$(printf '%s.%s.%s' "$TS" "$NONCE" "$BODY" | openssl dgst -sha256 -hmac "$FLEET_KEY" | awk '{print $2}')
curl -fsS -X POST "https://YOUR_WORKER/m/fleet-shield/ingest" \
  -H "Content-Type: application/json" \
  -H "X-Fleet-Agent: vps-1" -H "X-Fleet-Timestamp: $TS" \
  -H "X-Fleet-Nonce: $NONCE" -H "X-Fleet-Signature: $SIG" -d "$BODY"
```

## Data Stored & `/forget`

- **Workers D1:** `fs_agents`, `fs_nonces`, `fs_events`, `fs_candidates`, `fs_bans`, `fs_allowlist`, `fs_subscribers`, `fs_audit_log`. Nightly `cleanup()` purges events/resolved records older than 30 days and expired nonces.
- **Workers KV:** `fs:blocklist` read-heavy JSON snapshot (`etag`, `updatedAt`, `targets`), written only when active bans change.
- **tgcloud (`schema.js`):** `fs_servers`, `fs_bans`, `fs_reports`, `fs_allowlist`, `fs_audit`.
- **`/forget`:** Deletes user subscriptions/reports and anonymizes `created_by` / `actor_id` references to `0`.

## Threat Model & Quota Protections

- **No secrets in git:** Agent keys are derived per server and stored only as SHA-256 hashes; tokens live in `.dev.vars` / `wrangler secret`.
- **Fail closed:** Missing/invalid HMAC, stale timestamps, replayed nonces, or non-admin commands/callbacks/endpoints return `401` / `403` / `Admins only.` without mutating state.
- **Target & scope safety:** Rejects private, loopback, link-local, CGNAT, and multicast ranges (`PRIVATE_CIDRS` + multicast/reserved), enforces max CIDR width (`/24` IPv4, `/48` IPv6) and max TTL (`30d`), and blocks/deactivates bans overlapping the allow-list. Defensive only — never scans or connects to reported IPs.
- **Cloudflare free-tier quotas:** Rate limits use D1 `counters` (never KV); `fs:blocklist` is written to KV only on ban mutations/expiries with `try/catch` around `cache.put`; uses only 2 cron triggers (`0 3 * * *` and `*/15 * * * *`); alert delivery batches 25 chats per queue run with flood-control backoff.

## Run & Deploy

```bash
# Workers (local)
cd bots/fleet-shield/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev

# Workers (deploy)
npx wrangler d1 migrations apply DB --remote
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put FLEET_SIGNING_KEY
npx wrangler deploy

# Telegram Serverless (tgcloud)
cd bots/fleet-shield/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<ID>.tgcloud.ai/" }'
npx tgcloud status
```
