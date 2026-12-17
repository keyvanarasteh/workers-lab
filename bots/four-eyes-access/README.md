# Four-Eyes Access (`WRK-06`)

**BGT207 · Mehmet Berkle Yavuz ([@Berrkle](https://github.com/Berrkle))**

Time-boxed Zero Trust access for small teams. Nobody gets into a sensitive system on their own say-so: a grant
opens only after **two different approvers** say yes, it **closes by itself** when its time is up, the user can
kill everything with **one "This wasn't me" tap**, and every step lands in an **append-only audit log**.

## Problem & users

Small teams (a student club's server, a startup's production box, a lab firewall) usually share one standing
SSH key or admin password. Anyone holding it is in, at any time, from anywhere, and nobody can say afterwards
who opened what and why. The firewall checks *where* a packet comes from; it has no idea *who* is behind it.

Four-Eyes Access moves the decision to identity and time:

- **Requesters** (engineers, club members) ask for a named resource for a number of minutes, with a reason.
- **Approvers** (the people in `ADMIN_CHAT_IDS`) get Approve / Deny buttons. Two distinct approvals open the
  grant; one deny closes the request. The requester can never approve their own request.
- **Your servers** ask the bot before letting someone in (`/check`) and report every login (`/session`), so a
  login without a grant, or a login the user does not recognise, raises an alarm.

## Architecture

```mermaid
flowchart LR
  U["Requester<br/>/request prod-ssh 30 reason"] --> E["@workers-lab/engine<br/>webhook secret, rate limit"]
  E --> M["four-eyes-access module"]
  M --> D1[("D1<br/>fe_requests · fe_votes<br/>fe_sessions · fe_audit (append-only)")]
  M -->|notify_approvers| Q["Queue TASKS<br/>max_retries 0"]
  Q -->|Approve / Deny buttons| A1["Approver 1"]
  Q --> A2["Approver 2"]
  A1 & A2 -->|callback fe:ok / fe:no| M
  M -->|2 distinct approvals<br/>conditional UPDATE| G["Grant open until T"]
  G -->|expire, delay = minutes| Q
  S["Your server<br/>PAM / gateway"] -->|HMAC POST /m/four-eyes-access/check| M
  S -->|HMAC POST /m/four-eyes-access/session| M
  M -->|"🔑 New session? It was me / 🚨 This wasn't me"| U
  U -->|panic| P["Revoke all grants<br/>alert approvers"]
  C["Cron 03:00 UTC"] -->|cleanup| D1
```

## Commands

| Command | Who | What |
|---|---|---|
| `/resources` | everyone | What can be requested, with each resource's maximum minutes |
| `/request <resource> <minutes> <reason>` | everyone, private chat only | Opens a request and alerts the approvers |
| `/mine` | everyone | Your requests and active grants |
| `/withdraw <id>` | requester | Withdraws your pending request |
| `/panic` | everyone | Ends every active grant and pending request you have, now, and alerts approvers |
| `/pending` | approver | Pending requests with Approve / Deny buttons |
| `/addresource <name> <max_min> <description>` | approver | Adds or updates a resource (5–480 min cap) |
| `/delresource <name>` | approver | Removes a resource |
| `/revoke <id>` | approver | Ends a grant early |
| `/audit` | approver | The latest 15 audit entries |

Plus the engine's `/start`, `/help`, `/privacy`, `/forget`.

## Serverless features used

**Cloudflare Workers (D1 · Queues · Cron · Callbacks · HTTP endpoints · Mini App endpoint)**

- **D1:** requests, votes, sessions, resources and the audit log. The audit log has two SQLite triggers: rows
  cannot be updated, and cannot be deleted until they are 90 days old.
- **Queues:** `notify_approvers` fans the request out; `expire` is queued with a delay equal to the grant length
  and closes it exactly on time (re-queues itself if delivered early); `alert_approvers` sends panic and
  no-grant alarms. `max_retries: 0`, so nothing is sent twice.
- **Cron:** the engine's nightly job runs the module's `cleanup`: overdue grants, stale requests, 90-day retention.
- **Callbacks:** Approve / Deny / "This wasn't me" / "It was me" buttons.
- **HTTP endpoints:** `POST /m/four-eyes-access/check` and `/session`, HMAC-signed by your own servers.
- **Mini App endpoint:** `myAccess` returns the caller's active, pending and past grants.

**Telegram Serverless (`tgcloud/`): tables in `schema.js` · tasks (queue + delayed) · schedule · endpoint + Mini App**

The same commands and rules. `notifyApprovers`, `expire` (delayed) and `alertApprovers` are queued tasks; a
daily `cleanup` schedule applies retention; `endpoints/myAccess.js` feeds the Mini App in `app/`. Serverless has
no conditional UPDATE, so "one vote per approver" and "grant exactly once" are guarded with the atomic
`kv.add` (set-if-absent) before the row is written. Serverless has no secrets, so the HMAC server endpoints
(`/check`, `/session`) exist only on the Workers half.

## Threat model & security controls

| Threat | Control |
|---|---|
| One insider (or one stolen admin account) opens access alone | Two **distinct** approvals required; the requester can never vote; one vote per approver (primary key on Workers, `kv.add` on tgcloud). A request is refused outright if there are not two approvers other than the requester. |
| Two approvers click at the same moment, access granted twice | The grant is one conditional `UPDATE … WHERE status = 'pending' RETURNING`; only the call that changes the row sends the notice and queues the expiry. |
| A forgotten grant stays open forever | Every grant has an end time; every check compares `expires_at > now`, so even a lost `expire` task cannot extend access. Pending requests lapse after one hour. |
| Someone uses my access, or my account | Every grant notice carries a **"This wasn't me"** button; `/panic` and the session alert do the same: all grants and pending requests end at once and approvers are alerted. |
| A login without any grant | `/session` records it as `session_without_grant` and alerts every approver. |
| Forged or replayed server events | HMAC-SHA256 over `<timestamp>.<body>` with a 32+ character secret, constant-time compare, ±5 min window, a nonce that can be used once (`409` on replay), 4 KB body cap, D1 rate limit (120/min). No secret set = `503`, the door stays shut. |
| An attacker erases their trail | The audit log is append-only (SQLite triggers), kept 90 days, and **not** deleted by `/forget`. |
| Button or text injection | Ids come only from callback data and are re-validated; every user/server string is escaped with `escapeHtml`; resource names are `[a-z0-9-]{2,32}`. |
| Command spam | The engine's per-user rate limit (D1 `counters`), tgcloud `cache.incr` rate limit. |
| Admin command from a normal user | `guarded(ownerOnly(), …)` on Workers, `requireAdmin` on tgcloud; callbacks check `isGlobalAdmin`. |

## Data stored

See `bot.json` → `dataStored`. In short: requests, votes and session alerts for 90 days; audit entries for 90
days (not removed by `/forget` on purpose, stated in `/privacy`); resource definitions until removed.
`/forget` deletes your finished requests and your session alerts and cancels your pending request. An active
grant runs until it expires, so `/forget` cannot be used to dodge an approver's revoke.

## Connecting your server (enforcement point)

Any script that can make an HTTPS request can use the bot. Example for a PAM `pam_exec` hook or an SSH
`ForceCommand` wrapper:

```sh
#!/bin/sh
# FE_URL=https://<worker>/m/four-eyes-access  FE_SECRET=<same as FE_EVENT_SECRET>  TG_ID=<user's Telegram id>
body=$(printf '{"user_id":%s,"resource":"prod-ssh"}' "$TG_ID")
ts=$(date +%s)
sig=$(printf '%s.%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$FE_SECRET" -hex | sed 's/^.* //')
curl -fsS -X POST "$FE_URL/check" -H "x-fe-timestamp: $ts" -H "x-fe-signature: $sig" \
  -H 'content-type: application/json' -d "$body" | grep -q '"allowed":true' || exit 1

# after a successful login, tell the user (nonce: 16–64 url-safe chars, unique per event)
nonce=$(openssl rand -hex 16)
body=$(printf '{"nonce":"%s","user_id":%s,"resource":"prod-ssh","source":"%s"}' "$nonce" "$TG_ID" "${PAM_RHOST:-local}")
sig=$(printf '%s.%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$FE_SECRET" -hex | sed 's/^.* //')
curl -fsS -X POST "$FE_URL/session" -H "x-fe-timestamp: $ts" -H "x-fe-signature: $sig" \
  -H 'content-type: application/json' -d "$body"
```

## Run & deploy

**Workers**

```sh
cd bots/four-eyes-access/workers
cp .dev.vars.example .dev.vars        # bot token, webhook secret, admin token, FE_EVENT_SECRET
npx wrangler d1 create four-eyes-access   # put the id in wrangler.jsonc
npx wrangler queues create four-eyes-tasks
npm run db:migrate:remote
npx wrangler secret put TELEGRAM_BOT_TOKEN   # and TELEGRAM_WEBHOOK_SECRET, ADMIN_TOKEN, FE_EVENT_SECRET
npm run deploy
```

Set `ADMIN_CHAT_IDS` to **at least three** Telegram ids (you plus two approvers): four-eyes is refused with fewer
than two approvers other than the requester.

**Telegram Serverless**

```sh
npx tgcloud run tasks/setup '{ adminIds: [111, 222, 333], appUrl: "https://app<id>.tgcloud.ai/" }'
```

While on the Serverless waitlist: `npm run dev:tgcloud -- four-eyes-access` (see
[knowledge/06-tgcloud.md](../../knowledge/06-tgcloud.md#bekleme-listesindeyken-yerel-telegram-testi)).

## Tests

`npm run check` at the repository root. The Workers tests run the real SQL (RETURNING, ON CONFLICT, the audit
triggers) on `node:sqlite` through a small D1 adapter (`workers/tests/sqlite-d1.mjs`), and drive the module
through real Telegram updates and signed HTTP requests.

## Limits

- The local tgcloud runner talks to one test account only, so the two-approver flow is shown on Workers and in
  the tgcloud unit tests; locally you can show the refusal ("needs two approvers other than you") and the
  admin commands.
- `/check` answers per resource name; mapping Telegram ids to Unix accounts is up to your server script.
- Grants are capped at 8 hours (the Queues delay limit is 12 hours).
