# workers-lab knowledge graph

`workers-lab` is an open-source lab where students build one Telegram bot idea
on both Cloudflare Workers (`workers-engine`) and Telegram Serverless (`tgcloud`).
This graph records how the engine, security model and course workflow fit together.

- [[overview]] — repository layout, dual-platform model and design goals
- [[engine]] — `workers-engine` request pipeline, tasks, schedules and endpoints
- [[modules]] — the `BotModule` contract, built-in `basics` and `reminders` example
- [[security]] — edge guards, authentication, SSRF protection and secret hygiene
- [[tgcloud]] — the Telegram Serverless twin (`workers-engine-tgcloud`)
- [[courses]] — BGT207 and MYO062 task catalogs, rules and 20 + 20 rubric
- [[contributing]] — reservation flow, PR rules, proof video and acceptance gate
- [[lab-hub]] — the lab's own hub bot, Telegram group, domain and Mini App
- [[limits]] — Cloudflare free plan quotas and where this repository meets them
- [[tooling]] — typecheck, test runner, schemas, secret scan and CI checks
