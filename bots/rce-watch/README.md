# rce-watch (`WRK-00`)

Reference submission showing how to build a module on `@workers-lab/engine` using KV state, D1 subscriptions, cron polling, Queues fan-out, inline callbacks, and a Mini App endpoint.

## Problem & users

Security engineers and lab participants need timely alerts for high-severity Remote Code Execution (RCE) and actively exploited vulnerabilities without polling feeds manually.

## Architecture

```mermaid
flowchart LR
  Cron["Cron (0 */12 * * *)"] -->|pollSources| Feeds["CISA KEV / OSV (isPublicTarget)"]
  Feeds -->|new CVEs| KV["CACHE KV (rce:seen, rce:latest)"]
  KV -->|enqueue notify| Queue["TASKS Queue (max_retries: 0)"]
  Queue -->|sendAlert| D1["D1 rce_subscriptions"]
  D1 -->|escapeHtml + inlineKeyboard| TG["Telegram Bot API"]
  User["User /cves, /subscribe"] --> Engine["@workers-lab/engine"]
```

## Commands

- `/cves` — list the latest cached RCE / KEV advisories with inline detail buttons.
- `/subscribe [min_cvss]` *(admin)* — subscribe this chat to alerts (default `9.0`, range `0.0–10.0`).
- `/unsubscribe` *(admin)* — remove this chat from alerts.

## Threat model & security controls

- **SSRF:** outbound feed URLs are checked with `isPublicTarget()` and restricted to allow-listed advisory feeds.
- **XSS / HTML injection:** external advisory titles and IDs are treated as untrusted data and escaped with `escapeHtml()`.
- **Access control:** `/subscribe` and `/unsubscribe` are guarded with `guarded(adminOnly(), ...)`.
- **Free-plan limits:** `notify` alerts 25 chats per run, then queues itself with a cursor; flood control waits and resumes.
- **At-most-once delivery:** `notify` runs through Queues with `max_retries: 0` and de-duplicates advisories in KV.
- **Minimal data:** stores only subscribed `chat_id` and `min_cvss`; `/forget` deletes any matching user subscription row.

## Telegram Serverless half (`tgcloud/`)

The same commands on Telegram's infrastructure: tables instead of D1 and KV, a `pollKev` task every 12 hours, a
`notify` task that sends in batches of 25, a `latest` endpoint and a Mini App. The first poll only fills the table,
so subscribers get new entries, not the backlog. Stores subscribed chat ids, their threshold and the public
advisories. Deploy with a second bot: see [knowledge/06-tgcloud.md](../../knowledge/06-tgcloud.md).

## Run & deploy

```sh
cd bots/rce-watch/workers
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev
```

Deploy with `wrangler secret put TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `ADMIN_TOKEN`, then `npm run deploy` and `npm run setup -- <worker-url> bots/rce-watch/workers/.dev.vars`.
