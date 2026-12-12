# workers-lab — plan

> Status: **confirmed 12.12.2026** with decisions D1–D9 (section 12). **Build deadline: Thursday 17.12.2026 23:59**, so the instructor has the morning of the 18.12 lesson to review and announce. Repo is live and branch-protected at `keyvanarasteh/workers-lab` (`master`).

## 0. Progress (last update: 12.12.2026)

| Phase | State | Commit |
|---|---|---|
| P0 Governance | **done** | `c4e05d5` |
| `lat.md` knowledge graph | **done** — 10 nodes (`lat check` green) | `e2641ad` |
| P1 workers-engine | **done** — 29/29 tests, `scripts/test.mjs`, `scripts/setup.mjs`, Mini App, `workers-engine/README.md`, `bots/_template/workers/` dry-run green | `55545bc`, `5708853` |
| `.github/` templates & P8 settings | **done** — PR/issue templates, CODEOWNERS, Dependabot, CI `check`, P8 `SETTINGS.md`, `.local-setup/` git-ignored | `37174ce`, `77a16e2`, `54613be` |
| P2 rce-watch & gateway | **done** — sanitized `reference/rce-watch/` & `reference/gateway/`, ported `bots/rce-watch/workers/` (`WRK-00`), 42/42 tests + 3 `wrangler deploy --dry-run` green | `974b3b7` |
| P3 workers-engine-tgcloud | **done, rewritten 12.12** against the official Serverless SDK (the first version could not have run on Telegram): shared `lib/` + test fakes, template, `rce-watch` and hub twins, platform checks in `validate`; not yet pushed to a bot | `e852931`, then `fix/tgcloud-real-sdk` |
| P4 Schemas, scripts, CI | **done** — `schema/`, `reservations/`, `scripts/{validate,scan-secrets,changed-bots,engine-guard,catalog,new-bot}.mjs`, `catalog.json`, workflows | `66503ad` |
| P5 Tasks + briefs | **done** — `tasks/tasks.json` (51 tasks) → `tasks/TASKS.md`, `CONTRIBUTING.md` Turkish briefs + 40-pt rubrics | `f36afb2` |
| P6 Knowledge pages | **done** — `knowledge/00-overview.md` … `09-pentest-scope.md` + `README.md` | `ef8b8b2` |
| P7 Final secret scan | **done** — `scan-secrets` + full `git log -p --all` clean (0 tokens, 0 private refs) | `6bafe3c` |
| P8 Public repo & branch protection | **done** — `keyvanarasteh/workers-lab` live, About/topics & `master` protection applied | `e02f608` |
| P9 Lesson site (`teaching/invisibles/`) | **done** — obfuscated Astro build merged via `keyvanarasteh/keyvanarasteh.github.io#5` | `1b49bd3` (pages repo) |
| P10 Lab infrastructure (`lab/`) | **Workers hub live** on `workers.qrofessor.com` with GitHub webhook, Cloudflare Access and BotFather settings; **remaining:** second-bot `tgcloud push`, a real PIN sign-in test, launch | `f42dc1e`, PRs #4–#9 |

What stage 1 delivered: `createWorker` / `createBot` / `defineModule`; the built-in `basics` module (generated `/help`, new `/privacy` and `/forget`); the optional `reminders` module as the in-engine example of the whole contract; admin routes behind `ADMIN_TOKEN`; PIN sign-in through a verified Access JWT; `allowed_updates` computed from the bot; SSRF guard `isPublicTarget`; merged schema `0001_engine.sql`. History holds no private names (checked with grep over `git log -p`).

### Done beyond the original phases (12.12)

- [x] Hub fixes after the first deploy: KV writes, logs, Mini App, Telegram and email PIN sign-in (PRs #5, #6).
- [x] Menu button title from `MENU_BUTTON_TEXT` (PR #8).
- [x] Cloudflare free-plan limits researched and documented (`knowledge/10`, `lat.md/limits.md`).
- [x] Usage report `npm run usage`: quotas, CPU per Worker and Zero Trust seats with warnings; run by hand, nothing schedules it (PR #9).
- [x] Telegram Serverless limits documented (`knowledge/11`); unpublished quotas are marked as such.
- [x] `rce-watch` Workers alerts go out in batches of 25 with flood-control waits.
- [x] `catalog.json` is published to the `catalog` branch: a workflow cannot push to protected `master`, and the old PR check would have failed every `reserve:` PR.
- [x] Engine guard accepts Dependabot changes to workflow and package files.
- [ ] **Showcase posts with media and details** (`POST /github` in `lab/hub/workers/module.ts`). Today a post is only "PR closed: title, author".
  - Post to 🎬 Showcase once, when a PR is merged (`action=closed` and `merged`); say "merged", not "closed". Other actions on merged PRs post nothing.
  - Attach the pictures and videos from the PR description (several as one album). Accept only GitHub-hosted https URLs; YouTube and Drive proof videos stay as links with a preview. If Telegram refuses a file, still send the text.
  - Add details: PR number and link, a short summary or changelog from the description, changed files and `+`/`-` lines, task id and bot name when present, proof video link.
  - The description is untrusted text: escape it, cut it to Telegram's limits (1,024 characters for a caption), remove student numbers, and never mention people from it.
  - Skip or shorten dependency-bot PRs.
  - Tests for: merged with media, merged without, closed without merge, hostile URL, over-long description.
- [ ] **Engine update de-duplication:** move it from KV to D1. It costs one KV write per update against 1,000 free writes a day, in every bot built on the engine.

## 1. What workers-lab is

An open-source sibling of [os-lab](https://github.com/keyvanarasteh/os-lab) for **BGT207 Güvenlik Duvarı Çözümleri**. The 11.12.2026 lesson ("Görünmeyen Duvarlar", Zero Trust) ended with: *the wall moves from the building to the person, and the code that enforces it runs at the edge.* workers-lab is where students prove it by building on it.

The idea is simple: **students don't write a bot from scratch.** The repo ships a ready, secure, tested **`workers-engine/`** (taken from the instructor's own production bot, made generic). It already handles the webhook, its secret, de-duplication, sessions, rate limits, i18n, keyboards, conversations, background tasks, cron and the Mini App. Each student builds **one idea on both platforms**: as a module on the engine (`bots/<slug>/workers/`, deployed to their own free Cloudflare account) **and** as a Telegram Serverless project (`bots/<slug>/tgcloud/`, pushed with `tgcloud`), then opens a **pull request**.

**First example for students: `rce-watch`**, the instructor's CVE/RCE watcher. It is shipped as-is under `reference/rce-watch/` and ported as the first engine module, `bots/rce-watch/`. That module is the model of a finished submission.

**Grade weight:** the workers-lab PR is worth **40 of the 100 points of the BGT207 final project** (the final project is 60 % of the course grade): **20 for the Cloudflare Workers part + 20 for the Telegram Serverless part. Both are required.**

## 2. Lessons taken from os-lab

| os-lab has | workers-lab does |
|---|---|
| Task ids + one-file reservations (`reservations/<ID>.json`, PR titled `reserve: <ID>`) | Same model, ids `WRK-01` … `WRK-30`, same status flow (`reserved → in-progress → pr-open → done / released`) |
| `firewall-lab/companies/<slug>/` + JSON Schema + validator + auto catalog | `bots/<slug>/` + `bot.json` manifest + schema + validator + auto `catalog.md/json` |
| Per-lab CI workflow that validates every submission on PR | CI validates manifests, scans for secrets, and type-checks, tests and dry-run-builds the **engine + only the changed modules** |
| PR template, issue templates, Code of Conduct, Security policy, Apache-2.0 | Same files, adapted |
| `AGENTS.md` + `CLAUDE.md` + `lat.md/` knowledge graph | Same: agents read `AGENTS.md`, architecture lives in `lat.md/` |
| Acceptance gate: verification + proof video | Same: a PR is graded only with a proof video and a live bot |
| Desktop app, VM labs, MCP server, dashboard | **Not copied.** A catalog page and an os-lab MCP tool are phase 8, optional |

## 3. workers-engine: what students get without writing code

The engine is the instructor's own bot code, made generic: only git-tracked source is taken, never local secrets files, and every instructor-specific feature and identifier is removed.

| Engine part | Origin | Gives the student |
|---|---|---|
| `workers-engine/core/` | bot controller core (bot-agnostic by design) | `Registry` (`onCommand`, `onCallback`, `onCallbackPrefix`, `onText`, `onConversation`, `use`, `setFallback`), dispatcher with error boundary, `AppContext` (`reply`, `replyWithKeyboard`, `edit`, `answer`, `t()`), middleware (logging, trackUser, blockCheck, i18n, rateLimit, whitelist), D1 sessions, conversations, validators (`requireUrl`, `requireEmail`…), `UserError`, keyboards (64-byte data check), `escapeHtml`, chunking, pagination, deep links, admin guards, `defineEndpoint`, `defineTask`, logger |
| `workers-engine/bot/` | Telegram transport | webhook (secret token, size cap, `update_id` de-dup, 200 then `waitUntil`), `BotApi` that never logs the token, Mini App `initData` HMAC check, `setup` (setWebhook, command menus, menu button) |
| `workers-engine/handlers/ endpoints/ tasks/ schedules/` | serverless entry points | the serverless entry points in Telegram's own module layout; Queues with `max_retries: 0` (a message is sent once) |
| `workers-engine/web/` + `app/` | Mini App + web sign-in | Mini App shell with CSP, sign-in from a browser (sessions stored as SHA-256) |
| `workers-engine/edge/` | edge security helpers | `safeEqual`, CIDR, firewall rule evaluator (fail closed, `implicit-deny`), Cloudflare Access JWT check, router, http helpers, redacting logger |
| `workers-engine/gateway/` (optional) | the gateway worker | "one public door": the only Worker with a route; Access + IP rules in front of the bot |
| `workers-engine/modules/` (built-ins, on by default) | the generic commands | `/start`, `/help`, `/whoami`, `/settings`, `/tz`, `/cancel`, `/privacy` and `/forget` (new), `/broadcast` (admin) |
| `workers-engine/migrations/` | core schema only | users, sessions, rate-limit counters, web auth |

**Left out of the engine** (instructor-specific, stays private): device events, call automation, contacts, voice, device archive and their tables, every real chat/thread id, KV/D1 id, bot username and domain.

**Identity in a standalone Worker:** a student's Worker has a public URL, so the engine never trusts an identity *header*. Admin routes need a bearer `ADMIN_TOKEN` (constant-time compare, empty = closed), and e-mail identity comes only from a verified Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`, signature + issuer + audience + time).

### The module contract (what a student writes)

```
bots/<slug>/
  bot.json              manifest: id WRK-xx, author (name + GitHub), platform, features used, commands, data stored
  README.md             problem, users, Mermaid diagram, threat model, run + deploy, limits
  workers/              ── part 1 (20 pts): Cloudflare Workers ──
    module.ts           export default defineModule({ ... })   ← the student's idea
    locales.ts          texts, Turkish + English
    migrations/         optional: own D1 tables, prefixed with the slug
    tests/              at least one command, one storage path, one refusal
    worker.ts           3 generated lines: createWorker([module])
    wrangler.jsonc      generated by `npm run new-bot`, then edited: name, bindings, crons
    .dev.vars.example   placeholders only
  tgcloud/              ── part 2 (20 pts): Telegram Serverless ──
    tgcloud/handlers/ endpoints/ tasks/ lib/ schema.js
    tgcloud.jsonc  package.json
    tests/              lib/ unit tests + scripted `tgcloud run` cases
```

```ts
// bots/rce-watch/workers/module.ts (shape, not final code)
export default defineModule({
  id: 'WRK-00', slug: 'rce-watch',
  register(r) {
    r.onCommand('cves', listLatest).onCommand('subscribe', guarded(adminOnly(), subscribe));
    r.onCallbackPrefix('cve:', showDetail);
  },
  schedules: { '0 */12 * * *': pollSources },     // cron → the engine's scheduled()
  tasks: { notify: sendAlert },                     // Queues, sent once
  endpoints: { latest: getLatest },                 // Mini App / HTTP, behind the engine's auth
  locales, migrations: './migrations',
});
```

The engine's `build` step wires the student's module next to the built-ins: the built-ins register first, then the module. A module cannot replace the webhook, the secret check or the middleware order; CI checks that `workers-engine/` is unchanged in a student PR (engine fixes go in separate PRs).

### Telegram Serverless (tgcloud) flavour

`workers-engine-tgcloud/`: the shared library (`createBot` with `/help`, `/privacy`, `/forget`; escape, keyboard, validate, rate limit on `cache`, admin ids in `kv`) and in-memory fakes of the SDK for tests. Telegram deploys only what is inside a project's `tgcloud/`, so the library is copied into `tgcloud/lib/engine/` (`npm run sync-tgcloud`, checked by `validate`). The example to copy is `bots/_template/tgcloud/`: a `table()` schema, a scheduled cleanup, an endpoint and a Mini App. There are no secrets or environment variables, and `tgcloud.jsonc` holds only `static` and `schedules`. Guide: `knowledge/06-tgcloud.md`; limits: `knowledge/11`. It is half of the grade, so it is **checked live before students are pointed at it** (needs a second bot).

## 4. Repository layout (target)

```
workers-lab/
  README.md  LICENSE (Apache-2.0)  CONTRIBUTING.md  CODE_OF_CONDUCT.md  SECURITY.md
  AGENTS.md  CLAUDE.md  PLAN.md
  package.json            npm workspaces: workers-engine, workers-engine-tgcloud, reference/*, bots/*
  tsconfig.base.json  .editorconfig  .nvmrc (Node LTS)  .gitignore  .gitattributes
  .github/  workflows/ (ci, bots, secrets, catalog)  PULL_REQUEST_TEMPLATE.md  ISSUE_TEMPLATE/  CODEOWNERS  dependabot.yml
  lat.md/                 architecture graph
  workers-engine/         section 3
  workers-engine-tgcloud/ section 3
  reference/
    rce-watch/            the instructor's first worker, as-is, sanitized
    gateway/  agent/  crawler/   optional extra references (D4)
  bots/
    rce-watch/            the first module = the example submission
  knowledge/              student reading, Turkish first, then English
    00-zero-trust-story.md  01-workers-101.md  02-telegram-bot-101.md  03-telegram-serverless.md
    04-engine-modules.md    05-storage.md      06-security-rules.md    07-deploy.md
    08-access-and-tunnel.md
  schema/                 bot.schema.json  reservation.schema.json  README.md
  reservations/           _schema.json + WRK-xx.json
  tasks/                  tasks.json (source) → TASKS.md (generated)
  scripts/                validate.mjs  scan-secrets.mjs  changed-bots.mjs  catalog.mjs  new-bot.mjs  engine-guard.mjs
```

## 5. "Correctly configured for Workers": the baseline

- **Node LTS** pinned (`.nvmrc`, `engines`); one root `package-lock.json` (npm workspaces).
- **TypeScript strict**; binding types from `wrangler types`, checked in CI.
- **wrangler 4, `wrangler.jsonc`** with `$schema`, a recent `compatibility_date`, `observability.enabled: true`, `nodejs_compat` only when needed.
- **Bindings declared, secrets never:** KV / D1 / Queues / AI in `wrangler.jsonc`; tokens only with `wrangler secret put`, locally in git-ignored `.dev.vars`; every bot has `.dev.vars.example`.
- **No `account_id` in the tree.** Each student deploys to their own free account. CI never deploys.
- **Tests:** a small runner (`scripts/test.mjs`: esbuild bundles `tests/*.test.ts`, `node --test` runs them; no extra dependencies) + `wrangler deploy --dry-run` as the build check.
- **Lint:** strict `tsc` + `.editorconfig`. (Biome deferred: it would reformat the ported code and add style noise to student CI.)
- **Same scripts everywhere:** `dev`, `test`, `typecheck`, `build`, `check`, `deploy`, `types`, plus `setup` (sets webhook + commands) and `db:migrate:local|remote`.

## 6. What a student must do (the brief)

1. **Reserve** a task id (`reserve: WRK-xx` PR).
2. `npm run new-bot -- <slug>` → both halves, each a working bot in minutes: BotFather token, `wrangler secret put` + `npm run deploy` + `npm run setup` for Workers; `npx tgcloud login` + `npx tgcloud push` for Telegram Serverless. Two bots (one per platform) so the webhooks never fight.
3. **Part 1 — Workers (20):** build the idea as an engine module: own commands/buttons/conversation, and **at least 3 serverless features** used for a reason: KV, D1, Queues task, cron, inline keyboard + callback, Mini App endpoint, Workers AI, Cloudflare Access / tunnel, Durable Object.
4. **Part 2 — Telegram Serverless (20):** the same idea on tgcloud: handlers, at least one of `tasks/` (queue or schedule), a `schema.js` table, or an endpoint + Mini App; the same commands, `/privacy` and `/forget`.
5. **Keep the security rules** (section 7). Most come free with the engine; the student must not break them and must add the module-specific ones (allow-lists, input validation, minimal data).
6. **`bot.json` + `README.md`**: problem, users, Mermaid diagram, data stored, threat model, run, deploy, limits.
7. **Tests** for both halves and `npm run check` green in CI.
8. **Proof video** (unlisted YouTube or Drive, 3–5 min): both bots working, one refused/abuse case on each, the Cloudflare dashboard (logs or analytics) and `tgcloud status`. No token on screen.
9. **PR** with the "How it works" section filled in.

**Bonus:** Cloudflare Access on an admin page with an e-mail policy; a Mini App; a knowledge page; a good review of a classmate's PR; an engine fix in its own PR.

## 7. Security rules (blocking; from the lesson)

| # | Rule | Engine gives it | Student must |
|---|---|---|---|
| 1 | No secret in the tree | `.gitignore`, `.dev.vars.example`, CI secret scan | not paste tokens anywhere |
| 2 | Never log a token | `BotApi` and logger redaction | not log raw URLs or env |
| 3 | Verify every webhook (`secret_token`, constant time) | `bot/webhook.ts` + `safeEqual` | nothing (cannot be removed) |
| 4 | Fail closed | dispatcher error boundary, `implicit-deny` | refuse unknown/invalid input in their handlers |
| 5 | Identity, not location | `adminOnly`, `guarded`, whitelist middleware | put admin actions behind them |
| 6 | Rate-limit; send at most once | `rateLimitMiddleware`, Queues `max_retries: 0` | not bypass with direct loops |
| 7 | Validate and escape; fetched content is data | validators, `escapeHtml` | use them; AI modules wrap tool results |
| 8 | No private targets, no unauthorized scanning | `isPublicTarget` (from the crawler) | check only domains on their own allow-list |
| 9 | Minimal data | `/privacy`, `/forget` built-ins | declare their tables in `bot.json` and delete on `/forget` |
| 10 | One public door | gateway option, `workers_dev: false` on inner Workers | not add routes to inner Workers |

## 8. Task catalog (draft: 30 ids for 25 students, one student per id)

Every row is a **module** on the engine.

| ID | System | Features it pushes |
|---|---|---|
| WRK-00 | **rce-watch** — CVE/RCE watcher (instructor's example, not reservable) | cron, KV state, Queues, callbacks |
| WRK-01 | Firewall log alarm: UFW/pfSense lines POSTed to an endpoint → filtered alerts | authenticated endpoint, KV de-dup, rate limit |
| WRK-02 | CVE watch for one firewall vendor (FortiGate, pfSense, OPNsense, Sophos…) | cron, KV, CVSS filter |
| WRK-03 | TLS certificate expiry monitor for an allow-listed domain list | cron, D1, reminders |
| WRK-04 | Uptime / status bot with incident broadcast | cron, Queues, buttons |
| WRK-05 | New-subdomain watcher (certificate transparency) for your own domain | cron, KV diff |
| WRK-06 | Zero Trust access request: ask → admin approves with a button → time-boxed grant | callbacks, KV TTL, allow-list |
| WRK-07 | Phishing link checker (public blocklists) | fetch, cache, validation |
| WRK-08 | Security headers grader for allow-listed domains | fetch, scoring, `isPublicTarget` |
| WRK-09 | Honeypot paths (`/wp-login.php`, `/.env`) → daily scanner digest | gateway route, D1, cron |
| WRK-10 | WAF-as-code in front of a demo origin, block events to Telegram | gateway rules, fail closed |
| WRK-11 | Password breach check via k-anonymity range API (password never leaves the bot) | hashing, privacy design |
| WRK-12 | Firewall rule explainer/linter (UFW / nftables text → order problems) | parser, optional Workers AI |
| WRK-13 | File integrity registry: SHA-256 of shared files, verify on demand | D1, hashing |
| WRK-14 | IP reputation lookup (community APIs) with per-user quota | fetch, KV quota |
| WRK-15 | On-call / incident ticket bot with rotation | D1, cron, callbacks |
| WRK-16 | Security news digest per topic (RSS), de-duplicated, scheduled | cron, KV, Queues |
| WRK-17 | Lab attendance / quiz Mini App (no grades stored) | Mini App, endpoint, `initData` |
| WRK-18 | Firewall product finder Mini App over the os-lab firewall catalog | Mini App, static assets, search |
| WRK-19 | DNS record change monitor for your own zone | cron, diff |
| WRK-20 | Secret-leak sentinel for your own public repos | GitHub webhook, HMAC check |
| WRK-21 | Time-limited download links | R2 or KV, signed URLs, TTL |
| WRK-22 | Two-person approval for risky actions (four-eyes) | callbacks, D1 audit log |
| WRK-23 | Cloudflare Access audit: daily login summary for your app | scoped API token, cron |
| WRK-24 | Rate-limit lab: demo endpoint + bot showing who got throttled | Durable Object or KV |
| WRK-25 | Phishing awareness trainer (quiz from examples, no real sending) | inline quiz or Mini App, D1 |
| WRK-26 | Signed bot-to-bot relay between two Workers | service binding, HMAC |
| WRK-27 | New login/device alert with a "this wasn't me" button | callbacks, KV |
| WRK-28 | Workers AI security Q&A over the knowledge pages, prompt-injection guard | AI binding, tool results as data |
| WRK-29 | Exam/lab reminder bot for a class group (opt-in, per-user time zone) | cron, D1, deep links |
| WRK-30 | Own idea: proposed in an issue, accepted before reserving | — |

`tasks/tasks.json` gives each one: goal, required commands, features, security focus, a "done when" checklist and reading.

## 9. Rubric — 40 points (20 + 20, both required)

| Part | Workers (20) | tgcloud (20) | Evidence |
|---|---:|---:|---|
| Design: reservation on time, problem, diagram, threat model, `bot.json` | 3 | 2 | merged `reserve:` PR, README |
| Working and live: commands work, proof video | 6 | 6 | video, live test |
| Serverless features used for a reason (Workers ≥ 3, tgcloud ≥ 2) | 4 | 4 | code + `bot.json` |
| Security rules (section 7) kept and extended | 5 | 5 | review, tests, refused case in the video |
| Tests + CI green | 2 | 2 | GitHub checks |
| Can explain it ("How it works" + review answers) | — | 1 | PR thread |
| **Total** | **20** | **20** | |

**Bonus** (Access, Mini App, knowledge page, peer review, engine fix): up to +4, the total stays capped at 40.

**Acceptance gate:** each half is graded only with its proof in the video and its bot live. A missing half scores 0 of its 20. CI must be green. AI tools are allowed, as in class; the student must be able to explain every part.

## 10. Timeline (the instructor sets the dates: D3)

| Step | Suggested |
|---|---|
| Announce in class + Telegram | Week 13 lesson (18.12.2026) |
| Reservations close | 1 week after the announcement |
| Draft implementation PR | before final-exam week |
| Final PR deadline | final-exam date, **TBD** |

## 11. Build phases (after confirmation; one local commit each)

- [x] **P0 Governance:** README, LICENSE, CONTRIBUTING, CoC, SECURITY, AGENTS/CLAUDE, `.gitignore`, `.editorconfig`, `.nvmrc`, root workspaces.
- [x] **P1 workers-engine** — stage 1 (`55545bc`) + stage 2 done (`npm run check` 29/29, `bots/_template/workers/` `wrangler deploy --dry-run` green; `wrangler dev` local loop deferred until `workerd` postinstall is approved).
- [x] **P2 rce-watch:** `reference/rce-watch/` and `reference/gateway/` sanitized, `bots/rce-watch/workers/` (`WRK-00`) ported, `npm run check` (42/42) and all three `wrangler deploy --dry-run` builds green. Live alert test awaits a throwaway test bot token.
- [x] **P3 workers-engine-tgcloud:** `workers-engine-tgcloud/` (`lib/`, `handlers/`, `endpoints/`, `tasks/`, `schema.js`, `app/`), `bots/_template/tgcloud/`, `bots/rce-watch/tgcloud/`, `npm run check` (51/51) green. Live `tgcloud push` awaits instructor go + second test bot token.
- [x] **P4 Schemas, scripts, CI:** `schema/{bot.schema.json,reservation.schema.json}`, `reservations/_schema.json`, `scripts/{validate,scan-secrets,changed-bots,engine-guard,catalog,new-bot}.mjs`, `catalog.json`, `.github/workflows/{bots,secrets,catalog}.yml`. **Check:** `rce-watch` passes (`npm run check` 51/51 + validate + scan-secrets); synthetic fake token and engine-editing PR fail.
- [x] **P5 Tasks + brief:** `tasks/tasks.json` → generated `tasks/TASKS.md` (31 `WRK-00..30` + 20 `WPT-01..20`) via `scripts/tasks.mjs` (`--check` in CI); Turkish briefs and both 40-point rubrics (20 Workers + 20 tgcloud) in `CONTRIBUTING.md`. Grading sheets stay private.
- [x] **P6 Knowledge pages** `00`–`08` (+ `09-pentest-scope.md` for MYO062 + `README.md`), from the 11.12 lesson, the Zero Trust story, Telegram's Serverless documentation and BotFather settings.
- [x] **P7 Final secret scan** over the whole history (`scan-secrets` 261 files clean + 22,936-line `git log -p --all` history scan clean: 0 tokens, 0 secret files, 0 private references; `gitleaks` action wired in `.github/workflows/secrets.yml`).
- [x] **P8 (done):** public GitHub repo `keyvanarasteh/workers-lab` created, `master` pushed, About/topics and `master` branch protection applied (`SETTINGS.md`: `check`, CODEOWNERS review, conversation resolution, no force push).
- [x] **P10 Lab infrastructure** (section 14): `lab/hub/{workers,tgcloud,app,site}` built and tested on the engine (including `/privacy`, `/m/hub/github`, Mini App catalog, and `tgcloud` twin) with Cloudflare D1/KV/Queue IDs configured; live deploy/setup awaits instructor go.
- [x] **P9 Lesson site ("Görünmeyen Duvarlar"), obfuscated, on GitHub Pages.** Merged via `keyvanarasteh/keyvanarasteh.github.io#5` (`1b49bd3`) under `/teaching/invisibles/` (TR + EN, client JS obfuscated, HTML comments stripped, no source maps, no private IDs). Honest limit: obfuscation slows copying of the code; the text and images on a public page can still be read and saved.
- [x] **P10 Workers hub deployed** 12.12.2026 on `workers.qrofessor.com` (D1 migrations, secrets, webhook setup, `inSync`).
  - PR #4: all 51 tasks with live reservation status, `/github` + `/status`, `rce-watch` in the hub, one cron trigger (00, 03, 09, 12 UTC), CI lockfile fix.
  - PR #5: survives the KV daily write quota, stored logs, free plan limits (`knowledge/10-cloudflare-free-limits.md`).
  - PR #6: the Mini App loads; Telegram Login Widget and email PIN sign-in in a browser (PIN button appears once Access is set up).
- [x] **GitHub webhook (I6):** `pull_request`, `check_suite`, `push` → `/m/hub/github`, test delivery 200.
- [x] **Cloudflare Access (I4):** application on `/tg/auth/pin` (school domains) and on `/admin` (instructor), seat expiration, then `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` on the Worker. — done 12.12, with a service token for setup; seat expiration not set yet, a real PIN sign-in not yet tested.
- [x] **BotFather:** Main App and Menu Button `…/tg/app/`, Login Widget URL `https://workers.qrofessor.com` (not OpenID Connect), privacy policy, launch screen, direct link. — done 12.12 (privacy policy URL not confirmed).
- [ ] **tgcloud twin (I5):** `tgcloud push` with a second bot token; check it for the gaps fixed in the Workers hub.
- [ ] **Launch:** `os-lab` group topics and the matching link in `os-lab`, open the group, Restrict bot usage OFF.

**Known gaps before or soon after launch**
- First `rce-watch` cron run not yet checked against the 10 ms CPU limit.
- `rce-watch` alerts are not batched: they fail beyond roughly 45 subscribed chats.
- `catalog.json` lives on the `catalog` branch (section 0).
- `workers.qrofessor.com/` serves the Mini App's `index.html` instead of the landing page.
- `/status` shows the reservation file's status and PR link; it does not query CI.

### 11.1 Remaining work, in order (detailed)

**P1 stage 2 — finish the engine**
1. Port the four copied test files (`workers-engine/tests/`) to the new paths; 63 type errors today, all in tests. Gateway-specific cases move to `reference/gateway/tests/` (P2).
2. Root `scripts/test.mjs`: one runner for every workspace's `tests/*.test.ts` (esbuild → `node --test`).
3. New engine tests: `createBot` rejects bad/duplicate module, command, task and endpoint names; `allowedUpdates` follows registered handlers; `requireAdmin` (no token → 401, wrong → 401, right → pass, 11th try in a minute → 429); `accessEmail` without config → 404; `forgetUser` runs module `forget` and deletes engine rows; `/help` and `/privacy` list module lines; a cron fans out to every module job and one failure does not stop the others; an unknown task name is acked and logged.
4. Mini App (`workers-engine/app/`): treat `listReminders` as optional (404 → hide the section), drop `pendingReminders` from the profile view; keep the lesson title.
5. `workers-engine/README.md` (API, routes, env, how a module plugs in) and `lat.md/` pages (`lat.md`, `engine`, `modules`, `security`, `deploy`).
6. Sample bot `bots/_template/workers/` (`worker.ts`, `module.ts`, `wrangler.jsonc` with placeholders, `.dev.vars.example`, migrations copied as `0001_engine.sql` + module SQL from `0100_`) and a green `wrangler deploy --dry-run`. npm 11 holds back `workerd`'s postinstall: needed only for `wrangler dev`; approve it with `npm install-scripts approve workerd` when the dev loop is tested.
7. `scripts/setup.mjs` behind `npm run setup`: calls `POST /admin/tg/setup` with `ADMIN_TOKEN` from the environment or `.dev.vars`, prints the result.
8. **Check:** `npm run check` green at the root; `wrangler dev` answers a fake webhook locally with the right secret and refuses a wrong one.

**P2 — rce-watch** (reference as-is, then the first module) · **P3 — tgcloud engine** (`npm create @tgcloud/bot` layout, `lib/` helpers, `/privacy` `/forget`, scripted `tgcloud run` tests, one live push) · **P4 — schemas, scripts, CI** · **P5 — task catalogs + Turkish briefs + rubrics** · **P6 — knowledge pages** · **P7 — history secret scan** · **P8 — go public (approval)** · **P9 — lesson site** — as listed above.

**Needs the instructor:** a test bot token for P2/P3 live checks (BotFather, a throwaway bot), the go for one tgcloud push, and later the go for P8 and P9 pushes.

## 12. Decisions for the instructor

| # | Question | Recommendation |
|---|---|---|
| D1 | Weight | **40 = 20 Workers + 20 tgcloud** (instructor, 12.12) |
| D2 | Platform | **Both required** (instructor, 12.12) |
| D3 | Deadlines | **Repo ready 17.12.2026 23:59.** Student deadlines: instructor sets; suggestion in section 10 |
| D4 | Besides the engine and rce-watch, also publish `gateway`, `agent`, `crawler` under `reference/`? | **gateway: yes** (it is the "one door" of the lesson), agent + crawler: yes, sanitized |
| D5 | Student identity in public files | **Name + GitHub only**, no student numbers (KVKK); the mapping stays in the instructor's private records |
| D6 | Individual or pairs? | **Individual** |
| D7 | Peer review required or bonus? | **Bonus** |
| D8 | Public repo name/owner later | `keyvanarasteh/workers-lab`, Apache-2.0 |
| D9 | `workers-engine` as a folder inside workers-lab, or its own repo/npm package? | **Folder inside workers-lab** for this term (one fork, one PR for students); split it out later if other courses use it |
| D10 | MYO062 weight split | **40 = 20 Workers + 20 tgcloud**, same as BGT207 (to confirm) |
| D11 | A student in both BGT207 and MYO062 | **Two different ideas, two PRs** (one `WRK-xx`, one `WPT-xx`) |

## 13. MYO062 İleri Sızma Testi — the same repo, pentest additions

**40 % of the MYO062 final grade** also comes from pull requests to workers-lab: **new Workers and Telegram Serverless additions related to penetration testing**, built on the same engines (`workers-engine/`, `workers-engine-tgcloud/`), with the same contribution flow (reserve → `npm run new-bot` → PR → proof video).

**Where it lives:** `bots/<slug>/` like every bot, with `"course": "MYO062"` and a `WPT-xx` id in `bot.json` and in the reservation. Shared pentest building blocks that several bots need (scope check, CVSS calculator, report renderer) are proposed as a separate engine PR into `workers-engine/modules/pentest-kit/` and reviewed by the instructor.

**Hard rules on top of section 7 (blocking):**
1. **Scope first.** Every feature that touches a target reads the bot's **scope allow-list** (domains / IPs the student owns or a lab target) and refuses anything else. No scope configured = nothing runs.
2. **Passive and lab-only from Cloudflare.** No port scanning, brute force, exploitation or traffic floods from Workers or tgcloud (illegal without permission and against the platforms' terms). Active steps run only against the student's own lab VMs (os-lab Linux / Windows / Android labs).
3. **Rules of engagement in the README:** what is in scope, what is never touched, how a finding is reported.
4. **Evidence stays private.** Findings and captured callbacks are stored encrypted or hashed where possible, readable only by the bot's admin ids, deleted by `/forget` and a retention cleanup.
5. **Every target-touching action is logged** (who, what, which target, when) and rate-limited.

**Task catalog (draft, `WPT-01` … `WPT-20`, one student per id):**

| ID | System | Features |
|---|---|---|
| WPT-01 | Engagement scope manager: scope, rules of engagement, allow-list every other tool checks | D1, admin guard, callbacks |
| WPT-02 | Out-of-band interaction catcher (blind SSRF/XSS callbacks) for an authorized test, alerts in Telegram | module route, unique tokens, KV TTL |
| WPT-03 | Canary / honeytoken service: tokens that alert when used | routes, D1, alerts |
| WPT-04 | Passive subdomain recon from certificate transparency for in-scope domains | cron, diff, scope check |
| WPT-05 | Technology fingerprinting (headers, HTML) for in-scope URLs → CVE candidates | fetch, `isPublicTarget`, OSV lookup |
| WPT-06 | CVSS 3.1 / 4.0 calculator bot with vector parsing and explanations | inline keyboard, conversation |
| WPT-07 | Findings tracker → Markdown pentest report | D1, conversation, Mini App |
| WPT-08 | JWT inspector: decode, flag `alg: none`, weak claims, expiry (offline, user's own tokens) | parser, validation |
| WPT-09 | Encoder/decoder toolkit (base64, URL, hex, HTML entities, hashes identify) | inline mode |
| WPT-10 | Exploit / PoC watcher for the engagement's technology stack | cron, KV, Queues |
| WPT-11 | TLS / security-header audit for in-scope hosts with a graded summary | fetch, scoring |
| WPT-12 | os-lab Android lab bridge: MobSF scan results → Telegram summary | authenticated ingest route |
| WPT-13 | os-lab lab session notifier (Linux/Windows lab job started/finished/failed) | ingest route, HMAC |
| WPT-14 | Wordlist / payload library browser for authorized testing (curated, no generation) | Mini App, search |
| WPT-15 | Engagement evidence vault: screenshots/files with SHA-256 chain of custody | R2 or KV, hashing |
| WPT-16 | OWASP Top 10 / ASVS checklist runner per target | D1, callbacks |
| WPT-17 | DNS posture check (SPF, DMARC, DKIM, CAA, DNSSEC) for in-scope domains | DoH fetch, scoring |
| WPT-18 | Phishing-resistance quiz for a client's staff (awareness only, no sending) | Mini App, D1 |
| WPT-19 | Pentest timeline / time tracker with daily summary to the team chat | cron, D1 |
| WPT-20 | Own idea: proposed in an issue, accepted before reserving | — |

**Rubric:** the same structure as section 9 (20 Workers + 20 tgcloud, acceptance gate, bonus capped), with "Security rules" covering section 7 **and** the five rules above. *Decision D10.*

## 14. Lab infrastructure — the lab's own bot, group, domain, tgcloud and Mini App

The instructor creates **dedicated infrastructure for workers-lab**, separate from any personal bot. It runs the **workers-lab hub**: a bot built on `workers-engine` itself (the best demo of the engine is the lab's own front door) plus its Telegram Serverless twin and a Mini App. Students never get its tokens; they build their own bots on their own accounts.

### 14.1 What the instructor creates (needs the instructor's accounts)

| # | Thing | Where | Details |
|---|---|---|---|
| I1 | **Hub bot** | BotFather | `@qworkersbot` ("Qrofessor Workers", open-source framing); Inline Mode on; Privacy Policy `https://workers.qrofessor.com/privacy`; Mini App + Main App `https://workers.qrofessor.com/tg/app/` (Same-Origin Restriction on); Login Widget domain `workers.qrofessor.com`; Restrict bot usage ON until P8/P10 launch |
| I2 | **Telegram group** | Telegram | public open-source supergroup `workers-lab · Serverless Bots` with 8 topics: `📣 Announcements` · `💬 General & Help` · `💡 Ideas & Proposals` · `🔀 PRs & CI` · `⚡ Cloudflare Workers` · `☁️ Telegram Serverless` · `🎬 Showcase` · `🛡️ Security & Alerts`; `@qworkersbot` added as admin with Post in Topics + Pin rights (optional broadcast channel can be added at P8) |
| I3 | **Cloudflare** | zone `qrofessor.com` | the hub Worker on the custom domain **`workers.qrofessor.com`** (Workers → Custom Domains); D1 `workers-lab-hub`, KV `workers-lab-hub-cache`, Queue `workers-lab-hub-tasks`; Workers Static Assets for the landing page and Mini App |
| I4 | **Cloudflare Access** | Zero Trust | an application on `workers.qrofessor.com/admin*` with an e-mail policy (instructor only) and one on `/tg/auth/pin` (one-time PIN, school domain) for browser sign-in |
| I5 | **Telegram Serverless project** | BotFather → Serverless | the hub's tgcloud twin on a **second, tgcloud-only bot** (two platforms must not share one bot's webhook), Mini App at `app<id>.tgcloud.ai` |
| I6 | **GitHub webhook** | the public repo, after P8 | `pull_request`, `check_suite`, `push` events → `https://workers.qrofessor.com/m/hub/github`, with a webhook secret (HMAC) |
| I7 | **Secrets** | `wrangler secret put` / `tgcloud login` | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `ADMIN_TOKEN`, `GITHUB_WEBHOOK_SECRET`, optional `GITHUB_TOKEN` (read-only, for PR/CI status); never in the repo |

### 14.2 What the hub does

**Bot (Workers, `workers.qrofessor.com`)**
- `/tasks` — available task ids (BGT207 `WRK-xx`, MYO062 `WPT-xx`), from `reservations/` and `tasks/tasks.json`; `/task WRK-03` — one task's brief, required features and "done when" list.
- `/status <github>` — that student's reservation, PR, CI state and the acceptance-gate checklist (video link present, both halves present).
- `/start` deep links from the README and the Mini App; `/help`, `/privacy`, `/forget` from `basics`.
- **GitHub → group topics:** a `reserve:` PR opened/merged → 📌 Rezervasyonlar; a bot PR opened, CI green/red, merged → 🔀 PR akışı; a proof-video link in a merged PR → 🎬 Vitrin. HMAC-verified (`X-Hub-Signature-256`, constant time), de-duplicated by delivery id.
- **Daily digest** (cron) to 📣 Duyurular: reservations taken / free, open PRs, failing CI, days to the deadline.
- **rce-watch** as a live module posting to 🛡️ Güvenlik uyarıları (the example module, running for real).
- Admin (ids in `ADMIN_CHAT_IDS`): `/announce <topic> <text>`, `/topicid` (prints the current topic id once, for setup), `/broadcast`.

**Mini App (`workers.qrofessor.com/tg/app/`)**
- Task catalog with live availability and filters (course, feature, difficulty); one tap opens the GitHub "Reserve via PR" editor with the file pre-filled (like os-lab's Contribute page).
- "My progress": the signed-in student's reservation, PR, CI and checklist (identity from Telegram's signed `initData`, never from the client).
- Getting-started checklist (accounts, `npm run new-bot`, deploy, setup) and links to `knowledge/`.

**Landing page (`workers.qrofessor.com/`)** — what workers-lab is, the catalog of merged bots (from `catalog.json`), `/privacy` policy page (linked from BotFather), links to the repo, the group invite, and the lesson site (P9).

**tgcloud twin** — the same `/tasks`, `/task`, `/status` commands and the Mini App catalog on Telegram Serverless (`tgcloud/handlers`, `endpoints`, `schema.js` cache of tasks/reservations, a schedule that refreshes it). It is the reference for the 20-point tgcloud half.

### 14.3 Where it lives in the repo

```
lab/
  README.md              what the hub is, how to deploy it (instructor only)
  hub/
    workers/             module.ts (tasks, status, github webhook, digest, announce), worker.ts, wrangler.jsonc
    tgcloud/             the tgcloud twin
    app/                 Mini App front-end (catalog, my progress, getting started)
    site/                landing page (static)
```

`lab/` is the **only** place where the lab's real public identifiers may appear: `workers.qrofessor.com`, the hub bot's username, the group's public invite link, and the hub's KV/D1/Queue ids (ids are not secrets). Tokens never. CI treats `lab/` as instructor-owned (CODEOWNERS); a student PR that touches it fails `engine-guard`.

### 14.4 Steps and order

1. **Me:** build `lab/hub` on the engine after P1 stage 2 and P4 (it uses the same scripts and CI), with placeholders for I1–I7.
2. **Instructor:** create I1–I5, give me the bot username, group invite link and topic ids (or run `/topicid` in each topic), and the D1/KV/Queue ids (or let me run the `wrangler` create commands while logged in to the instructor's account, with approval).
3. **Me:** fill the ids into `lab/hub/workers/wrangler.jsonc`, run `npm run check`, then — **with approval** — `wrangler deploy` and `npm run setup` for the hub; `tgcloud push` for the twin.
4. **Check:** webhook `inSync`; `/tasks` and `/status` answer; a test PR event (signed with a test secret) lands in the right topic; Mini App opens inside Telegram and in a browser; Access blocks `/admin` for anyone else; no secret in the tree (`scan-secrets`).
5. **After P8:** instructor adds I6 (GitHub webhook) to the public repo; the first real `reserve:` PR shows up in 📌 Rezervasyonlar.

### 14.5 Decisions

| # | Question | Recommendation |
|---|---|---|
| D12 | Commit the hub's KV/D1/Queue ids and bot username in `lab/`? | **Yes**: they are identifiers, not secrets, and make the deploy reproducible; tokens stay secrets |
| D13 | One group for both courses, or one per course? | **One "workers-lab" group** with course tags in messages; BGT207 and MYO062 groups get a pinned link to it |
| D14 | Is the hub part of the 17.12 deadline? | **Code ready by 17.12** (with placeholders); going live depends on I1–I7 from the instructor |

## 15. Later (after the deadline, not started)

### Usage monitor in a workers-lab admin panel, with contributor accounts

Today: `npm run usage` reads one account from a terminal. Later: an admin panel on the workers-lab deployment.

- [ ] **Admin panel:** show the usage report (`scripts/lib/cf-usage.mjs`) with `ok` / `warn` / `critical` / `unknown`, behind Cloudflare Access.
- [ ] **Own accounts:** a contributor signs in and adds their Cloudflare account id and a **narrow, read-only** API token to watch their own quotas. Tokens are encrypted at rest (AES-GCM, key in a Worker secret), never shown again, never logged, deletable by the owner, removed by `/forget`.
- [ ] **Optional sharing:** a contributor may offer part of their free quota or resources to workers-lab, to raise what the lab can do. Off by default; a separate token with only the permissions that the shared resource needs; never a full-access or management token.
- [ ] **Sharing rules:** per contributor: which resources, daily cap or percentage, time window, what it may be used for, pause and revoke at any time, and an audit log of every use. The owner's own use has priority; the lab stops at the cap.

To settle before building:

- Whether Cloudflare's terms allow using other people's accounts to add up free-plan quotas. If not, sharing is limited to what the terms allow or is dropped.
- Consent and data protection (KVKK) for stored tokens. Sharing never affects a grade.
- Who is responsible when shared quota runs out or is abused, and how a leaked token is revoked.

### Real authenticated Telegram session abilities — ON HOLD (Workers, Gateway & Serverless)

Today: bots use the Bot HTTP API (and local dev/admin scripts use MTProto outside Workers). Later: add **real authenticated Telegram user-session** abilities across all three layers so authorized workflows can operate with full account capabilities (`list`, `read`, `send`, `manage`, etc.):

- [ ] **Session vault & auth flow:** secure per-user / admin MTProto session onboarding, encrypted storage (AES-GCM, key in Worker/Serverless secret), rotation, revocation, and `/forget` wipe.
- [ ] **Workers (`workers-engine` / `lab/`):** typed session client/adapter exposing full abilities — **list** (dialogs, groups, forum topics, members, admin logs), **read** (chat/DM history, replies, media, search), **send** (messages, media, replies, drafts, reactions), and **manage** (create/edit/close topics, pin/unpin, invite links, permissions, member moderation).
- [ ] **Gateway (`reference/gateway`):** authenticated routes, Access/JWT identity binding, per-ability RBAC & rate limits, and tamper-evident audit logging for every session action (never exposing raw session strings or API hashes).
- [ ] **Telegram Serverless (`workers-engine-tgcloud`):** parity session-ability endpoints/tasks & Mini App controls where Serverless SDK permits, or signed Worker bridge for MTProto transport where raw TCP/WebSocket is restricted.

To settle before building:

- Telegram API Terms of Service, flood-wait / anti-abuse guardrails, and explicit user consent (KVKK) before storing any user session.
- Strict separation between public contributor bots and privileged session-enabled deployments.
