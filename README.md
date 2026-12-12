<div align="center">

# workers-lab

### Görünmeyen Duvarlar — serverless Telegram bots at the edge

A ready, secure Telegram bot engine on **Cloudflare Workers** and **Telegram Serverless**.
Bring one idea, add it as a module, open a pull request.

[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=for-the-badge)](CONTRIBUTING.md)
[![License](https://img.shields.io/badge/LICENSE-Apache--2.0-blue?style=for-the-badge)](LICENSE)

</div>

## Why

A firewall that authenticates a subnet protects a building; a firewall that authenticates a person protects a
business. When your users, servers and bots are everywhere, the wall moves to the edge and checks **identity**,
not location. workers-lab is where you build that: small, serverless systems that verify every request, keep no
open ports, and tell you on Telegram when something happens.

It is the final-project lab of **BGT207 Güvenlik Duvarı Çözümleri** (İstinye Üniversitesi) and a sibling of
[os-lab](https://github.com/keyvanarasteh/os-lab). Anyone may use it and contribute. Its live hub is [workers.qrofessor.com](https://workers.qrofessor.com) and
[@qworkersbot](https://t.me/qworkersbot).

Want the local side too (firewall, Linux, Windows and Android security labs on your own computer)? See
[os-lab](https://github.com/keyvanarasteh/os-lab).

## What you get without writing code

| Part | What it already does |
|:--|:--|
| [`workers-engine/`](workers-engine/) | Telegram webhook with secret-token check and de-duplication, a token-safe Bot API client, sessions, rate limits, Turkish/English texts, keyboards, conversations, background tasks (Queues), cron, D1 storage, a Mini App shell with sign-in, admin guards, `/start` `/help` `/privacy` `/forget` |
| [`workers-engine-tgcloud/`](workers-engine-tgcloud/) | The same building blocks for Telegram Serverless: handlers, tasks, schedules, `schema.js`, Mini App endpoints |
| [`reference/`](reference/) | The instructor's reference workers, including **rce-watch** (CVE/RCE watcher with Telegram alerts) |
| [`bots/rce-watch/`](bots/rce-watch/) | The first module on the engine: what a finished submission looks like |

## For BGT207 students

Your final project's **40 points** come from one pull request here: **20** for your idea on Cloudflare Workers
and **20** for the same idea on Telegram Serverless. Both are required. Start with
[CONTRIBUTING.md](CONTRIBUTING.md), pick a task in [tasks/TASKS.md](tasks/TASKS.md), and reserve it.

```sh
git clone https://github.com/<you>/workers-lab && cd workers-lab
npm install
npm run new-bot -- my-idea      # creates bots/my-idea/workers and bots/my-idea/tgcloud
npm run check                   # validate, secret scan, typecheck, tests, dry-run builds
```

## Repository map

| Path | What it is |
|:--|:--|
| [`workers-engine/`](workers-engine/) | The Cloudflare Workers engine (do not edit in a student PR) |
| [`workers-engine-tgcloud/`](workers-engine-tgcloud/) | The Telegram Serverless engine (do not edit in a student PR) |
| [`bots/`](bots/) | One folder per idea, both platforms |
| [`reference/`](reference/) | Reference workers, sanitized |
| [`knowledge/`](knowledge/) | Reading: Zero Trust story, Workers, Telegram, tgcloud, storage, security rules, deploy |
| [`tasks/`](tasks/) | The task catalog (`WRK-xx`) |
| [`reservations/`](reservations/) | One file per claimed task |
| [`schema/`](schema/) | `bot.json` and reservation schemas |
| [`scripts/`](scripts/) | Checks, generators and `new-bot` |
| [`lat.md/`](lat.md/) | Architecture graph |

## Security

Every bot here follows the [security rules](knowledge/06-security-rules.md): no secrets in the tree, verified
webhooks, fail closed, identity not location, rate limits, validated input, no unauthorized scanning, minimal
data, one public door. Report vulnerabilities through the [Security Policy](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
