# AuthDiff (`WPT-20`)

- **Course:** MYO062 — İleri Sızma Testi / Advanced Penetration Testing (own vision, issue [#92](https://github.com/keyvanarasteh/workers-lab/issues/92))
- **Author:** Yusuf Yılmaz (`@yusufiyilmaz`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`) + a local os-lab agent (`agent/`)

## Problem

Broken Access Control is #1 in the OWASP Top 10, and BOLA (API1) and BFLA (API5) top the OWASP API Security Top 10
(2023). Scanners miss these bugs because every request is valid on its own: the bug only shows when you know **who**
sent it and **whose** data came back. Testers replay the same request as several identities (anonymous, user A,
user B, admin) and compare the answers, like the Burp *Autorize* extension. By hand this is slow, cells get
missed, and the evidence ends up as screenshots.

## Who it is for

- **Pentest teams and students** testing their own lab applications: one engagement scope, several admins, each
  admin sees only their own runs and findings.
- **Developers** who want to check after a fix that every role is refused where it should be: re-run the same
  request list and `/compare` tells them what was fixed, what is still open and what is new; `🛠 How to fix?` on a
  finding gives the remediation.

## How it works

1. **Scope first.** An admin adds the lab host in a private chat: `/scope add 192.168.56.10:3000`.
   An empty scope refuses every analysis.
2. **Active part, only in the lab.** In the os-lab VM, `agent/authdiff-agent.mjs` replays a request list once per
   role against my own OWASP Juice Shop. Each request is labelled: the role that **owns** the object, **admin_only**,
   **public** or **self**. GET requests are also probed with HEAD and OPTIONS (and, with `--allow-destructive`, a
   `POST` + `X-HTTP-Method-Override: GET`).
3. **Only a summary leaves the VM.** Per answer: status, length, JSON key **names**, SHA-256 of the canonical body,
   a "denied" hint and the **names** of sensitive keys. No body, no value, no token. The agent checks the batch with
   the bot's own validator first.
4. **Signed delivery (Workers).** The batch is signed with HMAC-SHA256 using the admin's own key (`/agentkey`) and
   posted to `POST /m/authdiff/ingest`. On Telegram Serverless, which has no secrets, the admin uploads the same
   JSON in the Mini App, authenticated by the platform-verified init data.
5. **Validation, then the diff.** Size cap → strict UTF-8 and schema → token-like data refused → every record host
   checked against the scope (one host outside = the whole batch refused). Then each (request, role) cell gets a
   verdict (table below).
6. **Result.** One private message per batch, the Role × Endpoint heatmap in the Mini App, finding cards with lab
   reproduction steps and triage buttons, a daily digest, an audit log of every action and refusal.
7. **Fix and retest.** `🛠 How to fix?` (or `/fix <id>`) shows reviewed remediation per verdict with its OWASP
   reference; on Workers, Workers AI adds a finding-specific suggestion. After the fix the agent runs again, and
   `🔁 Retest vs previous run` (or `/compare`) diffs the two runs cell by cell: ✅ fixed, 🆕 new, ⚠️ still open,
   ❔ not retested (a cell missing from the retest is never counted as fixed).
8. **Faster setup (optional).** `--from-har` turns a browser HAR export of a lab session into a draft request list
   (`{id}` templates, at most two objects per template). Only request lines are used: headers, cookies, query
   values and bodies in the HAR are never copied. Labels (owner / admin_only / public) stay the tester's decision.

## Architecture

```mermaid
flowchart LR
  subgraph LAB[os-lab VM — the only active part]
    AG[authdiff-agent.mjs] -->|GET/HEAD/OPTIONS per role| JS[OWASP Juice Shop]
  end
  AG -->|HMAC-signed summary batch| IN[Workers /m/authdiff/ingest]
  AG -.->|run.json uploaded by the admin| MA2[tgcloud Mini App ad_upload]
  IN --> GATE{size → schema → token check → scope}
  MA2 --> GATE2{same validation}
  GATE -->|refused| AUD[(ad_audit)]
  GATE -->|ok| DIFF[diff engine] --> D1[(D1: ad_runs, ad_findings)]
  GATE2 -->|ok| DIFF2[diff engine] --> TDB[(tgcloud db)]
  D1 --> TG[Admin private chat + Mini App heatmap]
  TDB --> TG
  TG -->|/compare: two stored runs| RT[Retest diff: fixed / new / still open]
  TG -->|How to fix?: verdict, OWASP id, template, roles| WAI[Workers AI fix suggestion]
  AI[AI Agent + agent/SKILL.md] -->|POST /m/authdiff/mcp Bearer| MCP[MCP Server]
  MCP -->|read-only scope & findings| D1
  ADM[Owner Cloudflare Access] -->|GET /m/authdiff/admin Access JWT| D1
```

The diff engine (`workers/diff.ts`, `tgcloud/tgcloud/lib/diff.js`) and the validator (`workers/batch.ts`,
`tgcloud/tgcloud/lib/batch.js`) are kept identical: `tgcloud/tests/fixtures/cases.json` is run against both.

## Rules of Engagement

- **In scope:** only lab hosts I own and run myself in os-lab (Juice Shop in Docker), added with `/scope add`.
  The agent additionally refuses any base URL or scope entry that is not a lab address (RFC1918, loopback,
  `*.local`, `*.lab`, `*.test`, `*.internal`).
- **Never touched:** anything not on the allow-list. The bots on Cloudflare and Telegram Serverless **never send a
  request to any target**; there is no fetch to targets in the cloud code at all.
- **Active testing only in the lab:** the local agent is the only component that talks to a target, at low rate
  (default 300 ms between calls, max 300 calls, 8 s timeout, no redirects), safe methods by default.
  Writes need `--allow-destructive` and are meant only for the lab VM.
- **Evidence:** role tokens stay in the VM (`.env`, gitignored). The bots store verdicts and numbers only
  (status, length, Jaccard, hash match), readable only by admins in `ADMIN_CHAT_IDS` (tgcloud: admin ids set by
  `tasks/setup`), only in a private chat or the Mini App. `/forget` deletes everything of that admin; everything
  expires after 30 days.

## Verdicts

| Verdict | When | OWASP |
|---|---|---|
| `BOLA_CONFIRMED` | a non-owner, non-admin role gets 2xx and the **same body hash** as the owner (owner answer ≥ 20 bytes with keys) | API1:2023 |
| `BOLA_LIKELY` | same, but hashes differ while key sets are ≥ 80 % similar and length within ±10 % | API1:2023 |
| `BFLA` | an admin-only request answers 2xx to a non-admin | API5:2023 |
| `FIELD_LEAK` | sensitive key names in a non-owner answer; `password`, `passwordHash`, `totpSecret` for **any** role | API3:2023 |
| `VERB_BYPASS` | GET is refused but HEAD, the method override, or OPTIONS returning the same object succeeds | API5:2023 |
| `ENFORCED` | the role is refused (401/403/404 or a "denied" body) | — |
| `PUBLIC` / `BASELINE` / `INCONCLUSIVE` | declared public · owner/admin/own data · 5xx, timeout or no owner answer | — |

## Commands & callbacks

All commands are for `ADMIN_CHAT_IDS` only and work only in a private chat (findings never reach a group).

| Command | What it does |
|---|---|
| `/roe` | Rules of engagement |
| `/scope add\|list\|remove <host[:port]>` | Allow-list (`host`, `host:port`, `*.domain`); empty = everything refused |
| `/runs` | Latest runs with red/amber/green counts |
| `/matrix <run_id>` | Role × endpoint matrix in text, with buttons |
| `/finding <id>` | One finding card with evidence and lab repro steps |
| `/compare [<run_id> <run_id>]` | Retest: the latest two runs (or two given ones, ordered by date) cell by cell: fixed, new, still open, not retested |
| `/fix <id>` | Remediation for one finding with its OWASP reference; on Workers plus a Workers AI suggestion |
| `/logs` | Audit log: who, action, target, result, time |
| `/agentkey` | (Workers) the admin's own agent signing key |
| `/privacy`, `/forget` | From the engine |

Buttons: **Heatmap** (Mini App), **Critical**, **Delete** (with confirmation), **Retest vs previous run**, and
**Confirm / False positive / Public** and **How to fix?** on each finding. Mini App tabs: Runs, Heatmap with a finding drawer, Scope & refusals, Upload. **Copy Markdown report** in the Mini App copies a run as
Markdown (findings, OWASP class, endpoint, roles, triage) for a pentest report.

## Local agent, MCP Server & Agent Skill

See [`agent/README.md`](agent/README.md) and [`agent/SKILL.md`](agent/SKILL.md). Short version:

```bash
node authdiff-agent.mjs --config lab.config.json --plan          # list the calls, send nothing
node authdiff-agent.mjs --config lab.config.json --out run.json  # run against the lab, save the batch
node authdiff-agent.mjs --config lab.config.json --send          # run, sign, send to Workers
node authdiff-agent.mjs --from-har session.har --config draft.json  # draft a request list from a HAR, send nothing
```

### MCP Server (`POST /m/authdiff/mcp`)

Stateless Streamable HTTP MCP server for AI coding/pentest agents (`GET`/`DELETE` → `405`, browser `Origin` → `403`, authenticated with the admin's derived Bearer key from `/agentkey`, rate-limited at 60 req/min). The key in the client config is that per-admin key — the same value the local agent reads from `AUTHDIFF_AGENT_KEY` on your machine — never the Worker's master `AUTHDIFF_AGENT_KEY` secret. A failed tool call (bad argument, unknown run) comes back as a tool result with `isError: true`; protocol problems get JSON-RPC errors. Read-only tools:

- `authdiff_check_scope(url)` — fail-closed check against `ad_scope` before touching any URL (writes an audit row, performs zero network calls).
- `authdiff_list_runs(limit?)` — lists the authenticated admin's recent runs (metadata and counts only).
- `authdiff_get_findings(run_id, severity?)` — returns BOLA/BFLA/field-leak/verb-bypass findings with OWASP API IDs and numeric/hash evidence only.
- `authdiff_compare_runs(run_a, run_b)` — retest check for an agent: the older run is the baseline, and the answer lists fixed, new, still-open and not-retested cells (stored verdicts only).

```json
{
  "mcpServers": {
    "authdiff": {
      "type": "http",
      "url": "https://<your-worker>.workers.dev/m/authdiff/mcp",
      "headers": { "Authorization": "Bearer ${AUTHDIFF_AGENT_KEY}" }
    }
  }
}
```

### Zero Trust Admin Page (`GET /m/authdiff/admin`)

Read-only HTML overview (scope allow-list, aggregate verdict counts, latest 20 runs and audit/refusal rows), protected by Cloudflare Access (`Cf-Access-Jwt-Assertion` verified via `verifyAccess` against `ACCESS_TEAM_DOMAIN` and `ACCESS_ADMIN_AUD`, plus optional `ACCESS_ADMIN_EMAILS`). Closed (`404`) until configured; served with `no-store` and `default-src 'none'` CSP.

## Data stored & `/forget`

| Where | What | Who can read | Deleted |
|---|---|---|---|
| `ad_scope` | allow-listed lab hosts, who added them | admins | `/forget` (own entries) |
| `ad_runs` | label, hosts, verdict counts, verdict matrix | the admin who sent the run | `/forget`, 30 days |
| `ad_findings` | verdict, severity, OWASP id, numeric evidence, triage | that admin | `/forget`, 30 days |
| `ad_audit` | who, action, target, result, time | that admin | `/forget` (own rows), 30 days |
| `ad_nonces` (Workers) | used ingest nonces | nobody | 10 minutes |

Never stored: response bodies, values, headers, cookies, tokens. `/compare` and the fix advice read existing rows
only; Workers AI answers are shown once and not stored.

## Threat model

| Threat | Control |
|---|---|
| Forged batch / one admin posing as another | HMAC-SHA256 with a per-admin key derived from the master secret; unknown admin and bad signature give the same `401` and write nothing |
| Replay | timestamp window ±300 s and single-use nonces (`409 REPLAY`), checked before the quota |
| Token or data leakage | the agent sends only names, hashes and numbers; the validator refuses JWTs, long secrets, Telegram/AWS keys and sensitive query parameter names |
| Using the agent against third parties | scope checked before start and before every call; non-lab hosts refused |
| Oversized or hostile input | 256 KB cap while reading, strict schema (unknown fields refused), strict UTF-8, 300 records |
| Findings leaking to a group | commands and buttons work only in the admin's private chat |
| Prompt injection or data leak through Workers AI | the model gets only the verdict, OWASP id, method, path template and role names (no body, value, hash or token), inside `<input>` marked as data; it never decides a verdict, its answer is HTML-escaped, and on error or timeout (8 s) only the reviewed advice is shown |
| Secrets copied from a HAR | `--from-har` reads only method, URL path and response type; headers, cookies, query strings and bodies are dropped, and the draft must pass the same fail-closed config check |
| Quota exhaustion | per-IP and per-admin rate limits, no KV writes per request, one message per batch, one daily digest |

## Run & deploy

```bash
# Cloudflare Workers (needs a Cloudflare account with 2FA)
cd bots/authdiff/workers
npx wrangler d1 create authdiff            # put the id into wrangler.jsonc
npx wrangler d1 migrations apply DB --remote
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put AUTHDIFF_AGENT_KEY  # 32 random bytes, hex
npx wrangler deploy                          # then POST /admin/tg/setup with ADMIN_TOKEN
# Mini App URL for BotFather: https://<worker>.workers.dev/tg/app/

# Telegram Serverless (a SECOND bot from BotFather)
cd bots/authdiff/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

While on the `@BotFather` Serverless waitlist, run the `tgcloud` half against a separate test bot with the
repository's local Telegram runner (see
[knowledge/06-tgcloud.md](../../knowledge/06-tgcloud.md#bekleme-listesindeyken-yerel-telegram-testi)). Create
git-ignored `bots/authdiff/tgcloud/.dev.vars.local` with `BOT_TOKEN`, `TEST_USER_ID` and `LOCAL_ADMIN=0` (nobody is
admin, to show the refusal; `LOCAL_ADMIN=1` for the admin commands), then from the repo root:

```bash
npm run dev:tgcloud -- authdiff
```

Offline verification for `tgcloud` (against `workers-engine-tgcloud/testing` fakes):

```bash
node --test bots/authdiff/tgcloud/tests/*.test.mjs
```

## Limits

- Verdicts depend on the owner / admin_only / public / self labels in the request list.
- Verb bypass is checked only for GET (the agent replays safe methods by default).
- Scope entries are exact hosts, `host:port` and `*.domain`; no CIDR or IPv6 in v1 (one lab target is enough, and
  it keeps the fail-closed check identical on both platforms).
- The scope list is shared by all admins (one pentest team, one engagement scope); runs, findings and audit rows
  are separated per admin.
- REST/JSON over HTTP only; GraphQL, WebSocket and multi-step flows are out of scope.
- `workers_dev: true`: without a custom domain, Telegram needs the workers.dev URL for the webhook (as in the
  reference `rce-watch`). Every public route authenticates: webhook secret token, signed Mini App init data,
  HMAC-signed ingest.
- The Workers Mini App upload is capped at 16 KB by the engine; bigger batches use the signed route.
- `wrangler.jsonc` keeps `CACHE` (KV) and `TASKS` (Queue) bindings because `@workers-lab/engine` declares them as required `Env` bindings; AuthDiff's own code writes nothing per request to KV.
- Telegram Serverless access is on the waitlist for me: the tgcloud half is complete with tests, runs on the
  local Telegram runner (see Run & deploy), and will be deployed as soon as access is granted.

## Measured on the free plan

Cloudflare Workers Observability, live Worker, 17 Dec 2026 (single invocations seen in the log, not a p99 over load):

| Request | CPU time | Wall time |
|---|---|---|
| `POST /m/authdiff/ingest` (signed Juice Shop batch, diff + D1 writes) | 38 ms | 593 ms |
| `POST /tg/webhook` (commands, buttons) | 7–14 ms | 0.4–2.1 s |
| `POST /tg/api/ad_matrix` (Mini App heatmap) | 7 ms | 126 ms |

Wall time is mostly waiting for D1 and the Telegram API. Webhook and Mini App calls stay around the free plan's
10 ms CPU per request; the ingest (one call per batch, at most 300 records) is the heaviest call. A p99 under load
was not measured: the bot is used by one admin in a lab, so there is no realistic load to measure.

## Proof video

- Proof video (4:49, unlisted): https://youtu.be/rJqMPRgKGYs

No voice, short Turkish captions. Shows: the empty-scope and out-of-scope refusals (`403`), a real run against
Juice Shop with BOLA and BFLA in the Mini App heatmap, the Markdown report export, a finding card with
**How to fix?** (Workers AI), the retest comparison (honestly "still open", since Juice Shop is not fixed), the MCP
server (`401` without a key, the 4 read-only tools, `authdiff_check_scope` refusing an out-of-scope host), the Access
admin page, Cloudflare logs, the `tgcloud` half on the local Telegram runner with one refusal, and `/privacy` +
`/forget`.

- **Telegram Serverless (`tgcloud`) access status:** The `bots/authdiff/tgcloud/` implementation, Mini App, and unit tests are complete and pass `npm run validate` and `node --test bots/authdiff/tgcloud/tests/*.test.mjs` against `workers-engine-tgcloud/testing` fakes. Because the author's Telegram account is on the `@BotFather` Serverless waitlist, live testing uses the repository's waitlist runner (`npm run dev:tgcloud -- authdiff` with a dedicated test bot and git-ignored `.dev.vars.local`) as documented in [knowledge/06-tgcloud.md](../../knowledge/06-tgcloud.md#bekleme-listesindeyken-yerel-telegram-testi). Instead of `tgcloud status`, the proof video shows the BotFather waitlist screenshot (personal info hidden), one allowed flow and one refused request (an admin command under `LOCAL_ADMIN=0`) on the local runner. The `tgcloud` Mini App does not run locally; its endpoints are verified by unit tests.
