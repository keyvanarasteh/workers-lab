# Firewall Policy Linter (`WRK-09`)

- **Course:** BGT207
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

Network and security administrators frequently misconfigure host and perimeter firewalls (such as leaving `default allow incoming` active or exposing SSH, RDP, and database ports to `0.0.0.0/0`) and need a fast way to compare enterprise firewall appliances by deployment tier and throughput. This bot provides deterministic UFW/nftables static policy linting and an interactive Firewall Product Finder Mini App across both Cloudflare Workers and Telegram Serverless.

## Architecture

```mermaid
flowchart LR
  TG[Telegram & Mini App] --> W[Cloudflare Workers / tgcloud]
  W --> L[UFW & nftables Linter Engine]
  W --> DB[(D1 / tgcloud DB)]
  W --> KV[(KV Best-Effort Cache)]
  W --> Q[Queues Batch Alerts]
```

## Data Stored

- **Cloudflare D1 (`firewall_lint_logs`):** Stores `chat_id`, `user_id`, detected firewall `engine` (`ufw` or `nftables`), truncated rule snippet (max 500 chars), `risk_score`, `severity`, JSON findings, and `created_at` (retained 90 days; deleted immediately on `/forget`).
- **Cloudflare D1 (`firewall_subscribers`):** Stores `chat_id`, `added_by`, and `created_at` for admin security broadcasts (deleted on `/forget` or `/unsubscribe`).
- **Cloudflare KV (`CACHE`):** Best-effort `fw:latest:<userId>` cache with 30-day TTL; quota refusals are caught without failing requests.
- **Telegram Serverless (`users`, `firewall_checks`):** Stores `user_id`, `first_name`, `seen_at`, and audit summaries (retained 90–180 days; deleted immediately on `/forget`).

## Threat Model

- **Webhook & Endpoint Auth:** Constant-time `X-Telegram-Bot-Api-Secret-Token` verification and HMAC-signed Telegram Mini App `initData` validation via engine middleware.
- **Fail-Closed Input Validation:** Empty, oversized (> 4,000 chars), or unrecognized syntax inputs are rejected with `UserError` (`400`) before parsing or database writes.
- **Output Escaping & Admin Guard:** All user-supplied rule snippets and outputs are escaped with `escapeHtml`; subscription and advisory commands are guarded by `adminOnly`.
- **Quota Resilience:** Frequent audit writes go to D1; KV writes are guarded with `tryPut` so hitting the 1,000 writes/day Free tier cap never causes unhandled exceptions.

## Run & Deploy

```bash
# Cloudflare Workers
cd bots/firewall-policy-linter/workers
cp .dev.vars.example .dev.vars
npx wrangler d1 migrations apply DB --local
npx wrangler dev

# Telegram Serverless (tgcloud)
cd bots/firewall-policy-linter/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
```

## Limits

- Static syntax and exposure linter only; does not connect to live routers or perform active network scanning.
- Input rulesets are capped at 4,000 characters and 80 lines per check to stay well within Cloudflare Workers 10 ms CPU time limit.
- Broadcast notifications execute in batches of 25 chats per Queue invocation to respect the 50 subrequests/invocation limit.
