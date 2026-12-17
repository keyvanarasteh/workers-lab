# FW Patch Triage (`WRK-02`)

- **Course:** BGT207
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)
- **Task:** Vendor Firewall CVE & Asset Patch Triage Hub

## Problem & users

The firewall is the most attacked box in a small company: FortiOS SSL-VPN, PAN-OS GlobalProtect, SonicWall SMA
and Cisco ASA bugs reach CISA's *Known Exploited Vulnerabilities* (KEV) catalog every month, and ransomware
crews use them within days. A two-person IT team cannot read every vendor advisory, so the question
"does this one hit **our** firewalls, and did we patch it yet?" gets lost in chat.

FW Patch Triage is for that team. They keep their firewall inventory (vendor, product, version, a label; never
IPs) in their Telegram group. The bot reads KEV twice a day, keeps only firewall vendors, scores each entry from
NVD, matches it against the inventory, and posts an alert with three buttons — **👀 Ack**, **✅ Patched**,
**🚫 N/A** — so triage happens where the team already talks. Overdue findings (past CISA's remediation due date)
are reminded daily, and `/patchstats` gives a one-line posture for the weekly meeting.

## Architecture

```mermaid
flowchart LR
  subgraph Sources["Public sources (fixed allow-list)"]
    KEV[CISA KEV JSON]
    NVD[NVD CVE API 2.0]
  end
  subgraph Workers["Cloudflare Workers — workers/"]
    CRON["Cron 0 */12 * * *<br/>pollKev + 12:00 overdue digest"]
    Q1[[Queue task: triage]]
    Q2[[Queue task: alert]]
    CMD["Commands + callbacks<br/>adminOnly / isChatAdmin"]
    EP["Mini App endpoint: summary"]
    D1[(D1: fwp_advisories, fwp_assets,<br/>fwp_findings, fwp_settings, fwp_events)]
    KV[(KV: fwp:latest snapshot)]
  end
  TG[Telegram team chat]
  KEV --> CRON
  CRON -->|new CVEs| D1
  CRON -->|1 write / poll| KV
  CRON -->|enqueue, 7 s apart| Q1
  Q1 -->|score| NVD
  Q1 -->|match inventory, open findings| D1
  Q1 --> Q2
  Q2 -->|≤ 20 messages / run, CVSS threshold| TG
  TG -->|/addasset /findings buttons| CMD
  CMD --> D1
  EP --> KV
```

The Telegram Serverless twin (`tgcloud/`) is the same pipeline: `schedules` in `tgcloud.jsonc` run `pollKev`
(every 12 h), `digest` (12:00 UTC) and `cleanup` (03:15 UTC); `tasks/triage.js` and `tasks/alert.js` are queued
with `tasks.enqueue`; the five tables are in `schema.js`; `endpoints/summary.js` feeds the Mini App in `app/`.

## Commands

| Command | Who | What |
|---|---|---|
| `/fwcves [vendor]` | everyone | Latest actively exploited firewall CVEs, with a details button each |
| `/vendors` | everyone | The vendor keys we follow (Fortinet, Palo Alto, SonicWall, Sophos, Check Point, Cisco ASA/FTD, Juniper SRX, Zyxel, WatchGuard, pfSense, OPNsense, Ivanti Connect Secure) |
| `/addasset <vendor> <product> [version] [label]` | chat admins | Add a firewall; known KEV entries are matched at once (back-fill) |
| `/assets`, `/delasset <id>` | chat admins | List / delete inventory (also a 🗑 button) |
| `/findings` | chat admins | Open and acknowledged findings, due date first, with triage buttons |
| `/threshold <0–10>` | chat admins | Minimum CVSS for alerts (default 7.0; KEV entries without a score always alert) |
| `/patchstats` | chat admins | Open / ack / patched / n.a. counts and how many are past the CISA due date |
| `/refresh` | bot owners (`ADMIN_CHAT_IDS`; tgcloud: admin list) | Read the KEV feed now — once an hour for the whole bot (D1 `counters` / `cache.add`) |
| `/privacy`, `/forget` | everyone | Engine built-ins; `/forget` also runs this module's cleanup |

## Data stored

| Where | What | Removed by |
|---|---|---|
| `fwp_assets` | chat id, vendor, product, version, label, who added it | `/delasset`; `/forget` deletes a private chat's rows and clears `created_by` in groups |
| `fwp_findings` | asset × CVE, status, alerted flag, who changed it last | asset delete; patched / n.a. rows after 180 days; `/forget` clears `updated_by` |
| `fwp_settings` | chat id, CVSS threshold | `/forget` |
| `fwp_events` | audit trail: chat, actor, action, target, time | 180-day retention; `/forget` clears `actor` |
| `fwp_advisories` | public KEV + NVD data | — (no personal data) |
| KV `fwp:latest` | last advisory snapshot | 3-day TTL |

No IP address, host name, serial number or configuration is ever asked for or stored.

## Threat model & security controls

| Threat | Control |
|---|---|
| Forged webhook / replayed update | Engine: constant-time `secret_token` check and update de-duplication (unchanged) |
| A group member who is not an admin edits the inventory or closes a finding | `guarded(adminOnly(), …)` on every write command; `isChatAdmin` on every button (tgcloud: `requireAdmin` with the admin list in `kv`, fail closed when empty) |
| Forged `callback_data` (other chat's finding, SQL in the id) | Strict regex `fws:[oapn]:<asset id>:<CVE>`; the UPDATE is `WHERE id = ? AND chat_id = ?`, so a button only works in its own chat; everything is bound, never concatenated |
| SSRF / scanning through the bot | The bot fetches only two fixed HTTPS URLs (CISA KEV, NVD) checked by `isPublicTarget` **and** a host allow-list; nothing a user types becomes a URL |
| Malicious feed text (HTML injection into Telegram) | Feed fields type-checked and length-capped on parse; every value escaped with `escapeHtml`; Mini App uses `textContent` only |
| Malformed input | Closed grammars for vendor (allow-list), product, version, label, threshold, asset id; anything else → `UserError` |
| Alert floods / quota exhaustion | `/refresh` once an hour per bot; alerts at most once (`alerted` flag, `max_retries: 0`), 20 per run with self re-enqueue, 429 `retry_after` honoured; 1 KV write per poll with refused writes caught; D1 for everything per-request; one cron expression (account has 5); NVD spaced 7 s / 35 s apart |
| Over-collection | Inventory has no network identifiers; 180-day retention; `/privacy` and `/forget` |

## Rejected-request scenarios (for the proof video)

1. A group member who is not an admin sends `/addasset fortinet FortiOS 7.2` → **"Admins only."**, nothing stored.
2. A non-admin presses **✅ Patched** → refused, the status stays `open`.
3. `/addasset acme Wall` → **Unknown vendor**; `/threshold 11` → **must be between 0.0 and 10.0**.
4. A crafted button `fws:p:evil:CVE-1` → **Invalid or expired button.**

## Run & deploy

```bash
# from the repository root
npm install --no-package-lock
npm run check

# Workers half
cd bots/fw-patch-triage/workers
npx wrangler d1 create fw-patch-triage            # put the id in wrangler.jsonc
npx wrangler kv namespace create CACHE             # put the id in wrangler.jsonc
npx wrangler queues create fw-patch-triage-tasks   # put the name in wrangler.jsonc (producer + consumer)
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npm run db:migrate:remote
npx wrangler deploy
# then set the webhook as in knowledge/07-deploy.md and run the cron once:
#   npx wrangler dev --test-scheduled  →  curl "http://localhost:8787/__scheduled?cron=0+*/12+*+*+*"

# Telegram Serverless half (a second bot from @BotFather)
cd ../tgcloud
npx tgcloud login && npx tgcloud push && npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud run tasks/pollKev '{}'
npx tgcloud status

# On the Serverless waitlist: run it locally with a separate test bot
#   bots/fw-patch-triage/tgcloud/.dev.vars.local  (git-ignored): BOT_TOKEN=…, TEST_USER_ID=…, LOCAL_ADMIN=1
npm run dev:tgcloud -- fw-patch-triage
```

Local demo order: `/start` → `/vendors` → `/addasset fortinet FortiOS 7.2.4 hq` (with `LOCAL_ADMIN=0`: refused) →
restart with `LOCAL_ADMIN=1` → `/refresh` (reads KEV now; a second `/refresh` is refused) → `/fwcves` → `/findings` → press **✅ Patched** → `/patchstats` → `/privacy` → `/forget`.
The first `pollKev` only fills the advisory table (no backlog alerts); assets added afterwards are matched at once.

## Limits & honest notes

- KEV says *which product* is exploited, not *which versions*: a match is "this product family is affected,
  check your version", which is why **🚫 N/A** exists. The version is kept for the human, not for matching.
- KEV entries carry no CVSS. Until NVD answers (5 requests / 30 s without a key), the score shows as `KEV`
  and alerts regardless of the threshold — an actively exploited bug should not be silenced by a missing number.
- In a private chat the Workers half treats only `ADMIN_CHAT_IDS` as admins (Telegram has no chat admins there);
  in groups, the group's administrators.
- The Mini App works on Telegram Serverless; on the waitlist it is covered by code and the `summary` endpoint test.
