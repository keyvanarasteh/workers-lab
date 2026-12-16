# Firewall Log Alarm (`WRK-01`)

- **Course:** BGT207 Güvenlik Duvarı Çözümleri
- **Author:** İremnur Yasav ([@iremysv](https://github.com/iremysv))
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & users

A firewall that blocks attacks but tells nobody is half a control. UFW and pfSense write thousands of lines a
day, most of them harmless LAN chatter (DHCP, NetBIOS, SSDP, mDNS), so nobody reads them, and a real SSH brute
force or a rule that accidentally opened RDP to the internet stays hidden in the noise.

Firewall Log Alarm is for the people who run small firewalls: a home lab, a school lab, a small office. A tiny
sensor script ships the firewall's log lines to the edge, the bot throws the noise away, counts what is left and
raises **one** Telegram alarm when something needs a human, with buttons to handle it on the spot. If nobody
reacts, it escalates by itself. Every morning it sends a digest.

## What it detects

| Alarm | Rule | Severity |
|---|---|---|
| **Attack burst** | one source gets ≥ `BURST_THRESHOLD` (20) **blocked** connections within `BURST_WINDOW_SEC` (300 s). One alarm per source per window. | `high` if a sensitive port (SSH, RDP, SMB, databases…) was hit or the burst is 3× the threshold, else `medium` |
| **Open door (exposure)** | a **public** source was **allowed** on a sensitive port (22, 23, 3389, 445, 3306, 5432, 6379, …). One alarm per source and port per hour. | `critical` |

Filtered before counting: multicast / broadcast destinations, DHCP/NetBIOS/SSDP/mDNS/LLMNR ports, and sources in
`TRUSTED_CIDRS` (your own scanners or monitoring). They are counted as *noise* / *trusted*, never alarmed.

De-duplication: a batch sent twice is refused (409), a source raises one burst alarm per window and one exposure
alarm per port per hour, and an incident already acknowledged or muted is never sent again by a late queue task.

The task brief suggests KV or a Durable Object for the burst counters. They live in D1 (`fla_bursts`, one atomic
upsert per source per batch) instead: the repository's quota rule forbids per-request KV writes (1,000 a day), and
a D1 upsert gives the same atomic count without another binding.

Incident lifecycle: `open` → **✅ Acknowledge** (`acked`) · **🔇 Mute 1 hour** (`muted`, the source raises no new
alarm for an hour) · **⏫ Escalate** (sent to the owners now). An incident still `open` after `ESCALATE_AFTER_SEC`
(900 s) is escalated automatically to the owners' private chats.

## Architecture

```mermaid
flowchart LR
  FW["UFW / pfSense<br/>/var/log/ufw.log"] --> Agent["agent/ship-logs.mjs<br/>HMAC-SHA256 signs each batch"]
  Agent -->|"POST /m/firewall-log-alarm/ingest<br/>x-fla-sensor, x-fla-timestamp, x-fla-signature"| Ingest

  subgraph Worker["Cloudflare Worker (@workers-lab/engine)"]
    Ingest["verify signature, clock, size<br/>rate limit (D1 counters)<br/>replay lock (D1 locks)"] --> Parse["parse + classify<br/>noise / trusted / event"]
    Parse --> D1[("D1<br/>fla_stats, fla_noise,<br/>fla_bursts, fla_incidents, fla_chats")]
    Parse -->|"threshold crossed<br/>or exposure"| Q["Queue TASKS<br/>alert · escalate (delay 900 s) · digest"]
    KV[("KV CACHE<br/>fla:mute:&lt;ip&gt; TTL 1 h")] -.checked.-> Parse
    Cron["Cron 0 6 * * *"] --> Q
  end

  Q -->|"sendMessage + inline buttons"| TG["Telegram alarm chat"]
  TG -->|"callback fla:ack/mute/esc:&lt;id&gt;<br/>owners, or admins of a listed alarm chat"| Worker
  Q -->|"not acknowledged"| Owners["Owners (ADMIN_CHAT_IDS)"]
```

Telegram Serverless half:

```mermaid
flowchart LR
  Admin["Admin"] -->|"/ingest sensor + pasted lines"| H["handlers/message.js"]
  Admin -->|"Mini App: paste box + dashboard"| E["endpoints/ingest, endpoints/summary<br/>init data verified by the platform"]
  H --> S["lib/store.js record()"]
  E --> S
  S --> DB[("schema.js tables<br/>fla_stats, fla_noise, fla_incidents, fla_chats")]
  S --> C[("cache: burst counter incr,<br/>mute and exposure keys with TTL")]
  S -->|"tasks.enqueue"| T["tasks/alert · tasks/escalate (delay)"]
  Sch["schedules: digest 06:00 UTC, cleanup 03:15 UTC"] --> T2["tasks/digest · tasks/cleanup"]
  T --> Chat["Alarm chats / admins"]
```

## Serverless features used

| Workers (≥ 3 required) | Purpose |
|---|---|
| **Endpoint** (`/m/firewall-log-alarm/ingest`) | authenticated log ingest from sensors |
| **D1** | hourly roll-ups, burst windows, incidents, alarm chats, rate-limit counters, replay locks |
| **Queues** | at-most-once alerts in batches of 25 with a cursor, **delayed** auto-escalation, digest fan-out |
| **Inline callbacks** | acknowledge / mute / escalate from the alarm itself |
| **Cron** | daily digest (`0 6 * * *`) and nightly retention cleanup (`0 3 * * *`) |
| **KV** | 1-hour mutes with TTL: written only by a human tap, read per alarm |

| tgcloud (≥ 2 required) | Purpose |
|---|---|
| **Tables** (`schema.js`) | the same roll-ups, incidents and chats |
| **Tasks** | `alert`, `escalate` (queued with `delay`), `digest`, `cleanup` |
| **Schedules** | daily digest, nightly cleanup |
| **Endpoints + Mini App** | admin dashboard and paste box (`ingest`, `summary`) |
| **cache** | atomic burst counter (`incr`), once-per-hour exposure (`add`), mutes (TTL) |

## Commands

| Command | Who | Workers | tgcloud | What it does |
|---|---|:-:|:-:|---|
| `/status` | owners | ✓ | ✓ | last 24 h: blocked / allowed / noise / trusted, top sources and ports, open incidents |
| `/alerts` | owners | ✓ | ✓ | open incidents with ack / mute buttons |
| `/digest` | owners | ✓ | ✓ | the daily digest, now (the cron sends it every day at 06:00 UTC) |
| `/rules` | owners | ✓ | ✓ | the detection rules: threshold, window, escalation delay, sensitive and noise ports, trusted CIDRs |
| `/mute <ip>`, `/unmute <ip>` | owners | ✓ | ✓ | silence one source for 1 hour, or lift it early |
| `/alarm_on`, `/alarm_off` | owners | ✓ | ✓ | this chat receives (or stops) alarms and the digest |
| `/ingest [sensor]` + lines | owners | — | ✓ | paste log lines (Serverless has no public HTTP route) |
| `/privacy`, `/forget` | everyone | ✓ | ✓ | engine built-ins |

**Owners** are the only admins of the commands. Workers: the ids in `ADMIN_CHAT_IDS` (`ownerOnly`). tgcloud: the
admin ids in `kv`, written only by `tasks/setup`. Every command reads or changes data that all chats share, so being
an administrator of some group is not enough: anyone can create a group and add the bot to it.

The **Acknowledge / Mute / Escalate buttons** (Workers, `mayHandle`) also accept an administrator of a chat that is
on the alarm list (`fla_chats`, which only an owner adds with `/alarm_on`). The creator of an unlisted group is refused
before Telegram is even asked. tgcloud buttons accept the admin ids in `kv` only.

## Data stored

No raw log line is ever stored.

| Where | What | Kept | Deleted by |
|---|---|---|---|
| `fla_chats` | chat id, language | until removed | `/alarm_off`, `/forget` |
| `fla_stats` | hour, sensor, source IP, port, protocol, action, hits | 14 days | nightly cleanup |
| `fla_noise` | hour, sensor, noise count, trusted count | 14 days | nightly cleanup |
| `fla_bursts` (Workers) / cache `fla:b:*` (tgcloud) | blocked hits per source per window | 1 day / 2 windows | cleanup / TTL |
| `fla_incidents` | kind, severity, sensor, source, port, hits, status; Workers also `acked_by` | 30 days | cleanup; `/forget` nulls `acked_by` |
| KV / cache `fla:mute:<ip>` | mute flag | 1 hour | TTL, `/unmute` |

The source IPs are attackers' addresses, not users' data, but they are still kept only aggregated and only as
long as the digest needs them.

## Threat model & security controls

| Threat | Control |
|---|---|
| Fake log lines to trigger or hide alarms | every batch is HMAC-SHA256 signed over `timestamp.sensor.body` with `INGEST_SECRET`; constant-time compare (`safeEqual`); no secret or one under 32 characters = endpoint closed (**fail closed**, 403) |
| Replaying a captured batch | timestamp must be within ±300 s; the signature is locked in D1 for 600 s, a second copy gets 409 |
| Flooding the endpoint / quotas | 64 KB and 500 lines per batch, 30 batches per sensor per minute (D1 counters), ≤ 300 roll-up rows and ≤ 100 burst sources per batch. Workers: ≤ 10 distinct src:port exposure checks, ≤ 10 mute reads and ≤ 5 incidents, so one request makes at most 38 D1 + KV + Queue calls (free plan: 50; the sum is in `workers/store.ts`). tgcloud: ≤ 10 exposure checks and ≤ 9 incidents (9 alerts + 1 escalation = the 10-task limit) |
| Log injection / XSS into Telegram | lines are parsed strictly: an address must parse as IPv4/IPv6, protocol `[a-z0-9-]`, ports 0–65535, lines ≤ 2 KB; anything else is ignored. Every value in a message is `escapeHtml`-ed; the Mini App uses `textContent` only |
| Alarm fatigue (people mute the bot) | noise and trusted sources are filtered; one alarm per source per window; mute is per source and expires |
| A stranger adds the bot to their own group to read attack data, subscribe to alarms or mute an attacker | every command is `ownerOnly` (Workers) / `requireAdmin` (tgcloud); being a group's creator does not count |
| Someone in the alarm group, or in another group, closes an incident | buttons check `mayHandle` (Workers: an owner, or an admin of a chat on the alarm list) / `isAdmin` (tgcloud); callback data carries only a numeric id and is validated (`^\d{1,12}$`) |
| Nobody reacts | delayed queue task escalates to the owners after 15 minutes |
| A lost mute hides an attack | mute reads fail **open to alarm** (a failed read alarms, and so does a source past the 10-read cap of one batch); a refused mute write leaves the incident `muted` (closed) and warns that the mute could not be saved and alarms keep coming (Workers: a pop-up for the person who pressed, and the edited alarm the whole chat sees; tgcloud: in the edited alarm) |
| KV daily write quota | KV is written only by the mute button; counters live in D1 (Workers) and `cache.incr` (tgcloud) |
| Secrets in git | `INGEST_SECRET` is a Wrangler secret; the shipper reads it from `FLA_INGEST_SECRET` in its environment |

## Run & deploy

### Workers

```sh
cd bots/firewall-log-alarm/workers
npx wrangler d1 create fla-db            # put the id in wrangler.jsonc
npx wrangler kv namespace create CACHE   # put the id in wrangler.jsonc
npx wrangler queues create fla-tasks     # put the name in wrangler.jsonc (producer + consumer)
npm run db:migrate:remote
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put INGEST_SECRET     # openssl rand -hex 32
npm run deploy
ADMIN_TOKEN=... npm run setup -- https://<worker>.workers.dev   # from the repository root
```

Then in the alarm group: add the bot, send `/alarm_on`.

### Sensor

```sh
export FLA_INGEST_SECRET=<the same INGEST_SECRET>
node agent/ship-logs.mjs --url https://<worker>.workers.dev/m/firewall-log-alarm/ingest --sensor lab-fw --file /var/log/ufw.log --follow
node agent/ship-logs.mjs --url https://<worker>.workers.dev/m/firewall-log-alarm/ingest --sensor lab-fw --demo   # synthetic attack
```

`--demo` sends an SSH burst (→ high alarm), a slow scan under the threshold (no alarm), SSDP/mDNS noise
(filtered) and an RDP connection allowed from the internet (→ critical alarm). Addresses are from the
documentation ranges (203.0.113.0/24, 198.51.100.0/24).

### Telegram Serverless (second bot from BotFather)

```sh
cd bots/firewall-log-alarm/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

Optional settings in the same call: `threshold`, `windowSec`, `escalateAfter`, `trusted: ["198.51.100.0/24"]`.

## Tests

`npm run check` at the repository root. Workers tests run against a real SQLite database with this bot's
migrations (`workers/tests/d1.ts`); tgcloud tests use the shared in-memory `sdk` fakes. Covered: both log formats,
fail-closed parsing, signature / clock / size / replay checks, threshold crossing once per window, mutes, trusted
sources, exposure, alert fan-out and buttons, non-admin refusal, escalation once, endpoints, digest, `/forget`
and cleanup. Also: the creator of an unlisted group is refused for every command and button (with a fake
`getChatMember` that answers `creator`), an admin of a listed alarm chat may acknowledge, 401 for a request without
signature headers, 200 ALLOW lines to SSH are one exposure, a worst-case batch stays under 50 binding calls (the
D1 fake counts queries), and a refused mute write.

## Limits

- One shared `INGEST_SECRET` for all sensors; the sensor name is signed, but a leaked secret lets anyone post as any
  sensor (rotate it with `wrangler secret put`).
- Detection is per source IP: a distributed attack from many addresses, each under the threshold, raises no burst
  alarm (it still shows in the digest totals).
- tgcloud has no public HTTP route, so its logs arrive by `/ingest` (≤ 4,096 characters per Telegram message) or
  the Mini App (≤ 64 KB).
- Clock skew over 5 minutes on the sensor makes every batch fail with 401.
- tgcloud: if two admins press a button on the same incident at the same moment, both can succeed (the status is
  read, then written, not changed in one atomic step); the incident still ends up closed.
- Only UFW kernel lines and pfSense / OPNsense `filterlog` lines are understood; iptables `LOG` lines without the
  `[UFW …]` prefix are ignored.
