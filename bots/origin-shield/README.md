# Origin Shield (`WRK-30`)

- **Course:** BGT207 — Firewall Solutions (Original Vision Track — Issue [#99](https://github.com/keyvanarasteh/workers-lab/issues/99))
- **Author:** Mahmut Çirka (`@mahmutcirka`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Vision

Teams often deploy Cloudflare WAF in front of an origin server while leaving the origin reachable directly over `0.0.0.0/0:443` or exposing the real origin IP through SPF `ip4:` records, co-located MX entries, or unproxied DNS. Additionally, origin reverse proxies frequently misconfigure `X-Forwarded-For` trust or omit Authenticated Origin Pulls (mTLS), allowing attackers to bypass edge protections and spoof client IPs.

**Origin Shield** delivers a cohesive, fail-closed edge-to-origin trust console across both Cloudflare Workers and Telegram Serverless:

1. **Fail-Closed Domain Allow-List (`/allow`)**: Empty allow-list blocks all audits and rule generation; IP literals, wildcards, and private/RFC1918/localhost targets are rejected.
2. **Passive Edge-Cloaking & Bypass Audit (`/audit`)**: Performs passive DoH DNS queries (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `CAA`) and a single passive HTTPS header check (`redirect: 'manual'`) to verify whether resolved IPs fall within Cloudflare's official edge CIDR ranges, detect SPF/MX origin-IP leaks, and compute an **Origin Cloaking Score (0–100)**.
3. **Origin Firewall Generator (`/genfw`)**: Generates least-privilege **UFW**, **nftables**, and **Nginx Real-IP + Authenticated Origin Pulls (mTLS)** rules locked strictly to official Cloudflare IPv4/IPv6 CIDR ranges.
4. **Offline Firewall Bypass Linter (`/lintfw`)**: Deterministically inspects pasted UFW/nftables/Nginx snippets for `0.0.0.0/0` WAF bypasses, spoofable `X-Forwarded-For` trust, missing `ssl_verify_client on`, exposed port 80, and unrestricted admin/DB ports.
5. **Cloudflare CIDR & Cloaking Drift Monitor (Cron + Queues)**: Every 6 hours checks Cloudflare's official IPv4/IPv6 CIDR fingerprint and enrolled allow-listed domains; sends at-most-once alerts with inline triage buttons (`[UFW Rules]`, `[Nginx mTLS]`, `[Acknowledge]`, `[Mute 24h]`).
6. **Origin Shield Console Mini App**: Interactive Telegram Mini App backed by signed `initData` endpoints on both platforms.

## Architecture

```mermaid
flowchart LR
  TG[Telegram User / Mini App] -->|Webhook / tma initData| W[Cloudflare Workers @workers-lab/engine]
  TG -->|Bot API / Serverless.call| TC[Telegram Serverless tgcloud]
  W --> D1[(D1: os_domains, os_audits, os_cidr_snapshots, os_audit_log)]
  W --> KV[(KV: 12h CIDR & 6h Report Cache)]
  W --> Q[Queues: max_retries=0 Alerts]
  W --> CRON[Cron 0 */6 * * * Drift Sweep]
  W -. Passive DoH / Single GET .-> CF[Cloudflare DoH & Official CIDR Lists]
  TC --> TDB[(tgcloud SQLite schema.js)]
  TC --> TT[tgcloud tasks: driftSweep, alert, cleanup]
```

## Commands

| Command | Access | Description |
|---|---|---|
| `/allow add\|list\|remove <domain>` | Owner / Admin | Manage authorized public domain allow-list |
| `/audit <domain>` | Owner / Admin | Run passive DoH + edge cloaking audit with inline triage buttons |
| `/genfw <ufw\|nftables\|nginx> <domain>` | Owner / Admin | Generate Cloudflare-only + mTLS origin firewall rules |
| `/lintfw <rules>` | Public (rate-limited) | Offline WAF-bypass & spoofing linter for pasted rules |
| `/cidrs` | Public | Display active Cloudflare edge CIDR baseline digest & counts |
| `/report <domain>` | Owner / Admin | Generate sanitized Markdown posture report (KV-cached on demand) |
| `/privacy`, `/forget` | Public | Built-in engine privacy disclosure and complete user data wipe |

## Data Stored & Privacy

- `os_domains`: allow-listed public domain names, owner ID, last score/grade, mute timestamp.
- `os_audits`: passive audit score, grade, cloaked flag, and structured findings JSON (30-day retention).
- `os_cidr_snapshots`: public Cloudflare IPv4/IPv6 CIDR baseline fingerprint and counts.
- `os_audit_log`: immutable action log (`actor_id`, `action`, `target`, `decision`, `detail`, `created_at`; 30-day retention).
- KV cache: `os:cf:cidrs` (12h TTL) and `os:report:<domain>` (6h TTL) — zero per-request KV writes, all `put()` calls wrapped in `try/catch`.
- `/forget` deletes all user-owned rows across `os_domains`, `os_audits`, and `os_audit_log`.

## Threat Model & Security Controls

1. **No secrets or real IDs in git:** `wrangler.jsonc` uses `REPLACE_WITH_...` placeholders; tokens live only in `.dev.vars` / `wrangler secret` / `.tgcloud/`.
2. **Webhook & Mini App Auth:** Constant-time `secret_token` check in `@workers-lab/engine`; Mini App endpoints verify Telegram `tma <initData>` (Workers) and platform `ctx.initData.user` (`tgcloud`), gated by `ADMIN_CHAT_IDS` / `isAdmin`.
3. **Fail-Closed & SSRF Protection:** Empty allow-list refuses all target operations; `normalizeDomain` + `isPublicTarget` reject private/RFC1918/loopback IPs, localhost, wildcards, and non-public suffixes.
4. **100% Passive:** Only queries public DoH metadata and performs a single `GET` with `redirect: 'manual'` against allow-listed domains—never connects directly to origin IPs or scans ports.
5. **Quota Safety:** Zero per-request KV writes (rate limits and updates live in D1 / `cache.incr`), bounded Cron batch (`<= 4` domains per 6h sweep), `max_retries: 0` on Queues, `< 10 ms` CPU budget.

## Run & Deploy

```bash
# Cloudflare Workers
cd bots/origin-shield/workers
cp .dev.vars.example .dev.vars
npx wrangler d1 migrations apply DB --local
npm run dev

# Telegram Serverless (tgcloud — use a SECOND bot token)
cd bots/origin-shield/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

## Limits

- Passive DoH and single-GET edge inspection cannot verify origin firewall rules behind a correctly cloaked edge—use `/lintfw` on your actual host config to verify origin-side lockdown.
- Cloudflare Free Plan caps KV writes at 1,000/day and Cron triggers at 5/account; all KV writes are optional caches wrapped in `try/catch` and Cron runs every 6 hours.
