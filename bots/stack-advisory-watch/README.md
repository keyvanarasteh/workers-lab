# Stack Advisory Watch (`WPT-06`)

**MYO062 İleri Sızma Testi · Mehmet Berkle Yavuz ([@Berrkle](https://github.com/Berrkle))**

A pentest team declares what an engagement's assets run (`api.acme.example` runs `npm/express@4.17.1`). The
bot watches public advisory databases for exactly that stack, flags what is **exploited in the wild** (CISA KEV)
and what has a **public PoC**, ranks it for this engagement, and sends a private triage alert. It is
**passive only**: it never sends a single packet to an asset.

## Problem & users

During a multi-week engagement, hundreds of advisories appear every day. Almost none matter to the target,
and the ones that do get lost: a new critical in the exact Express version the client runs, with a PoC on
GitHub, is the most valuable thing a tester can learn that morning. Generic CVE feeds cannot tell them apart.

- **Pentest leads / testers (admins):** declare the engagement, its scope and its stack; triage findings.
- **The client:** gets a tester who reports "your version is hit, it is exploited in the wild, here is the
  advisory" without anyone scanning their servers to find out.

## Architecture

```mermaid
flowchart LR
  A["Admin<br/>/engage /scope /stack"] --> E["@workers-lab/engine<br/>webhook secret, rate limit, ownerOnly"]
  E --> M["stack-advisory-watch"]
  M --> D1[("D1<br/>engagements · scope · stack<br/>findings · kev · audit")]
  C1["Cron 0 */12 * * *"] -->|pollAll| Q["Queue TASKS<br/>max_retries 0"]
  C2["Cron 30 4 * * *"] -->|kev| Q
  Q -->|scan: in-scope stack only| OSVB["api.osv.dev/v1/querybatch<br/>(allow-listed, https)"]
  Q -->|enrich: ≤15 per run| OSVV["api.osv.dev/v1/vulns/:id"]
  Q -->|kev| KEV["www.cisa.gov KEV feed"]
  OSVV --> R["rank: severity + KEV + PoC + asset tier"]
  R --> D1
  R -->|new findings only| T["Private alert chat<br/>Ack / Ignore / Fixed"]
  X["Engagement assets"] -. "never contacted" .- M
```

## Rules of engagement

**In scope.** Only the domains (and their subdomains) and CIDRs an admin adds with `/scope` for an engagement
you are authorised to test. A stack component is accepted only if its asset is in that scope, and every scan
re-checks the scope: remove a domain and its components stop being watched at once. An empty scope means
nothing is watched and `/scan` is refused.

**Never touched.** The assets themselves. The bot makes HTTPS requests to two hosts only, `api.osv.dev` and
`www.cisa.gov`, through one function that refuses any other URL. No port scan, no banner grab, no brute force,
no exploit, no traffic of any kind to an engagement's hosts, from Cloudflare or from Telegram Serverless.
Active verification of a finding is done by the tester, by hand, against the client's authorised targets or
your own os-lab VMs, outside this bot.

**Findings: storage, protection, reporting.**

- Stored in D1 (`saw_findings`) with only the advisory id, aliases, a 200-character summary, severity, KEV/PoC
  flags and the score. No exploit code, no client data beyond the declared asset names.
- Readable only by `ADMIN_CHAT_IDS`: every command and button is `ownerOnly`, the Mini App endpoint checks the
  admin list, and alerts go only to the chat an admin set with `/watch` (keep it a private chat).
- Deleted by `/endengagement`, by the creator's `/forget`, and automatically 90 days after their last change.
- Reported through `/findings` (top 10 by score, with Ack / Ignore / Fixed) and the Mini App (top 25).

## Commands (all admin-only)

| Command | What |
|---|---|
| `/engage <slug> <name>` | Creates an engagement |
| `/engagements` | Lists engagements with scope / stack size and alert state |
| `/scope <slug> [add\|del <domain or CIDR>]` | Shows or edits the scope allow-list |
| `/stack <slug> [add <asset> <ecosystem> <package> <version> [tier] \| del <id>]` | Shows or edits the declared stack. Tier 1 = crown jewel |
| `/watch <slug> [off]` | Sends this engagement's alerts to this chat |
| `/scan <slug>` | Runs the passive scan now (once per 10 minutes) |
| `/findings <slug>` | Top 10 open findings with triage buttons |
| `/saudit <slug>` | The engagement's audit log |
| `/endengagement <slug>` | Deletes the engagement with its scope, stack and findings |

Plus the engine's `/start`, `/help`, `/privacy`, `/forget`. Ecosystems: npm, PyPI, Go, Maven, crates.io,
Packagist, RubyGems, NuGet, Hex, Pub.

## How the ranking works

OSV only returns advisories whose affected ranges include the declared version, so every match already applies.
Score (0–100) = severity (CRITICAL 40, HIGH 30, MODERATE 20, unknown 15, LOW 10) + **30** if a CVE alias is on
CISA KEV + **15** if a reference is marked `EVIDENCE` or points at a PoC / exploit + asset tier (1: +15, 2: +5,
3: 0). When OSV has no severity label, the bot computes the CVSS 3.x base score from the vector itself
(tested against the specification's examples).

## Serverless features used

**Cloudflare Workers (D1 · Queues · Cron · Callbacks · Mini App endpoint):** D1 for all state; Queues for
`scan` → `enrich` fan-out (15 advisories per run, to stay under the free plan's 50 subrequests) and the daily
`kev` refresh; two crons (12-hourly poll, daily KEV) plus the engine's nightly retention; triage buttons;
the `findings` endpoint for the Mini App.

**Telegram Serverless (`tgcloud/`): six tables in `schema.js` · scheduled `pollAll`, `kev`, `cleanup` ·
queued `scan` and `enrich` · `endpoints/findings.js` + Mini App in `app/`.** Same commands and rules; at most
10 tasks queued per run, as the platform allows.

## Threat model & security controls

| Threat | Control |
|---|---|
| The bot is used to attack or probe a target | No code path contacts an asset. One `feedJson()` door with an https allow-list (OSV, CISA) plus `isPublicTarget` on Workers; redirects are refused (`redirect: 'manual'` + 3xx check). |
| Watching something you are not authorised for | Scope first: stack additions outside scope are refused and audited, scans re-check scope, empty scope = no scan. |
| Leaking findings | Admin-only everywhere (commands, buttons, Mini App endpoint); alerts only to the admin-chosen chat; 90-day retention; `/endengagement` and `/forget`. |
| Malicious advisory text (XSS / HTML injection) | OSV and KEV data is untrusted: ids are regex-checked, summaries capped at 200 chars, every value `escapeHtml`'d; the Mini App uses `textContent` only. |
| Abuse / quota exhaustion | `/scan` cooldown (D1 lock on Workers, `cache.incr` on tgcloud), engine rate limit per user, 200 components per engagement, 12-hour polling, batched D1 writes, `max_retries: 0`. |
| Duplicate alerts | Primary key `(engagement, component, advisory)`; only `INSERT … ON CONFLICT DO NOTHING RETURNING` rows are alerted. |
| Repudiation | `saw_audit` records who, what, which engagement and target, when, for every target-touching action (scope, stack, scan, triage). |

## Run & deploy

**Workers**

```sh
cd bots/stack-advisory-watch/workers
cp .dev.vars.example .dev.vars
npx wrangler d1 create stack-advisory-watch   # id into wrangler.jsonc
npx wrangler queues create saw-tasks
npm run db:migrate:remote
npx wrangler secret put TELEGRAM_BOT_TOKEN    # and TELEGRAM_WEBHOOK_SECRET, ADMIN_TOKEN
npm run deploy
```

Then in a private chat with the bot: `/engage acme ACME test` → `/scope acme add acme.example` →
`/stack acme add api.acme.example npm express 4.17.1 1` → `/watch acme` → `/scan acme`.

**Telegram Serverless:** `npx tgcloud run tasks/setup '{ adminIds: [<your id>] }'`, or on the waitlist
`npm run dev:tgcloud -- stack-advisory-watch` with `LOCAL_ADMIN=1`.

## Tests

`npm run check`. The Workers tests run the real SQL on `node:sqlite` through a small D1 adapter and drive the
pipeline (KEV → scan → enrich → alert) with a fake network that records every URL, asserting that only the two
feed hosts were contacted.

## Limits

- OSV covers language ecosystems, not OS packages or appliances (FortiOS, Exchange…); add those as a later feature.
- The KEV feed is about 1.5 MB of JSON; on the Workers free plan parsing it is the heaviest step of the day.
- PoC detection relies on OSV reference types and URL patterns, so it can miss a PoC or flag a write-up.
