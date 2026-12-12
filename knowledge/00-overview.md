# Overview

`workers-lab` is a serverless security bot laboratory built on two platforms:

- **Cloudflare Workers** (`workers-engine/`, TypeScript + D1 + KV + Queues + Cron)
- **Telegram Serverless** (`workers-engine-tgcloud/`, `@tgcloud/cli` + `schema.js` + scheduled/queued tasks)

Every submission in `bots/<slug>/` implements **one idea across both platforms** so students and contributors practice edge security, identity verification, rate limiting, and minimal data design end to end.

## Workflow

1. **Reserve a task ID** (`reservations/<ID>.json` via a `reserve: <ID>` PR).
2. **Scaffold both halves:** `npm run new-bot -- <slug> --id <ID>`.
3. **Implement & test:** build the `workers/` module and `tgcloud/` twin, add unit tests, and run `npm run check`.
4. **Deploy & verify:** deploy both bots using **two separate BotFather tokens** (one webhook per bot), record a 3–5 minute proof video, and open a PR.

## Further reading

- [01 — Edge and Gateway](01-edge-and-gateway.md)
- [02 — Zero Trust](02-zero-trust.md)
- [03 — BotFather and Mini Apps](03-botfather-and-miniapps.md)
- [04 — Security Rules](04-security-rules.md)
- [05 — Workers Engine](05-workers-engine.md)
- [06 — Telegram Serverless (tgcloud)](06-tgcloud.md)
- [07 — Deploy and Setup](07-deploy.md)
- [08 — Troubleshooting](08-troubleshooting.md)
- [09 — Pentest Scope (MYO062)](09-pentest-scope.md)
