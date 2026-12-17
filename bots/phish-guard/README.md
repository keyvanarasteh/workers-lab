# Phish Guard (`WRK-07`)

- **Course:** BGT207 Firewall Solutions
- **Author:** Ufuk Babasız ([@ufuk888](https://github.com/ufuk888))
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)
- **Proof video:** https://youtu.be/M_bGAvyofuQ

## Problem

Most account takeovers that students and small offices see do not start at the firewall. They start with a link
in an SMS, an e-mail or a Telegram DM ("your parcel is waiting", "e-Devlet refund", "PayPal limited"), or with a
password that already leaked somewhere else. A perimeter firewall cannot see inside those messages.

Phish Guard is the user-side layer in front of that perimeter, inside Telegram:

1. **`/check <link>`:** explains in seconds why a link is dangerous. It analyzes the address and **never opens
   it**, so no fetch, no redirect following and no SSRF.
2. **`/breach`:** a k-anonymity password breach check. The Mini App hashes the password **on the phone**, and only
   the first 5 hex characters of the SHA-1 leave it.
3. **`/quiz` and `/tips`:** an awareness trainer built from real Turkish lures (PTT parcel, e-Devlet refund,
   Telegram Premium, quishing, "mum, new number").
4. **Reports and blocking:** users report suspicious hosts, and admins block them with one tap. A daily OpenPhish
   snapshot adds hosts that the community has already confirmed.

## Architecture

```mermaid
flowchart LR
  U[User in Telegram] -->|/check /breach_sha1 /quiz| W[Worker: @workers-lab/engine + phish-guard module]
  MA[Mini App: SHA-1 on device] -->|POST /tg/api/check, range, quiz| W
  W --> H[phish.ts heuristics<br/>no fetch of user links]
  W --> D1[(D1: pg_checks, pg_lists,<br/>pg_feed, pg_reports, pg_quiz, pg_subs)]
  W -->|5-char prefix only| HIBP[api.pwnedpasswords.com/range]
  W -->|pgReport| Q[[Queue]] -->|Block / Ignore buttons| A[Admins]
  C[Cron 06:00] -->|pgFeed, pgTips| Q
  Q -->|daily| OP[OpenPhish public feed on GitHub raw]
  Q --> KV[(KV: pg:feed:meta)]
  subgraph tgcloud twin
    T[handlers + lib/phish.js] --> S[(schema.js tables)]
    T --> TK[tasks: report, feed, tips, cleanup]
  end
```

- **One rule set for both halves.** `workers/phish.ts` holds the platform-free logic (heuristics, k-anonymity
  match, quiz, tips). `tgcloud/tgcloud/lib/phish.js` is the same file compiled to JavaScript, and a tgcloud test
  fails if the two drift apart. To regenerate it, run this from the repository root:
  `node -e "const {transformSync}=require('esbuild');const fs=require('fs');fs.writeFileSync('bots/phish-guard/tgcloud/tgcloud/lib/phish.js','// GENERATED from bots/phish-guard/workers/phish.ts (esbuild transform) — edit the .ts file, then regenerate.\n'+transformSync(fs.readFileSync('bots/phish-guard/workers/phish.ts','utf8'),{loader:'ts',format:'esm',target:'es2022'}).code)"`
- **Workers serverless features:**
  - D1 stores the lists, checks, reports, quiz and subscriptions, and the `counters` table holds the rate limits.
  - KV keeps the feed metadata (one write a day, and a refused write is caught).
  - The Queue carries three tasks: `pgReport`, `pgFeed` and `pgTips` (the tips are paged in batches of 50).
  - Cron triggers run at `0 6 * * *` (feed and tips) and `0 3 * * *` (the engine cleanup).
  - Inline callbacks handle the report, block/ignore and quiz buttons.
  - Four Mini App endpoints are verified with signed init data: `check`, `range`, `quiz` and `quiz_answer`.
- **tgcloud features:**
  - The same commands work on `schema.js` tables.
  - `tasks/report.js` is a queue task.
  - `feed`, `tips` and `cleanup` run as schedules.
  - The `endpoints/` folder holds the same four Mini App calls.
  - The Mini App is the same `app/` with `tg-api=tgcloud`.

### Link heuristics (score 0–100)

| Signal | Example | Weight |
|---|---|---|
| Admin block list / OpenPhish feed | — | danger |
| `@` userinfo trick | `https://login.microsoftonline.com@secure-auth.top/` | 40 |
| Look-alike brand (Levenshtein ≤ 1–2, digit swaps) | `paypa1-secure.com` | 40 |
| Brand inside a foreign domain | `ptt-kargo-takip.xyz` | 35 |
| Bare IP host / Punycode (`xn--`) | `http://203.0.113.9/login` | 30 |
| Shortener (destination hidden, **not followed**) | `bit.ly/…` | 20 |
| Risky TLD, open-redirect parameter | `.xyz`, `?url=https://…` | 15 |
| Deep subdomains, many hyphens, lure words, `http`, odd port | `giris-hesap-dogrula…` | 10 |

A score of 60 or more is **danger** and 25 or more is **suspicious**. Anything lower is shown as "no known red
flags", never as "safe". The admin allow list (for example the university's own domain) overrides the heuristics.

## Data Stored

| Where | What | Deleted by |
|---|---|---|
| D1 `pg_checks` / tgcloud `pg_checks` | user id, **host only** (no path, no query), verdict, score | `/forget`, 30-day cleanup |
| `pg_reports` | reporter id, host, status, deciding admin | `/forget`, 30 days after the decision |
| `pg_quiz` | user id, correct/total answers (no grades, no student numbers) | `/forget` |
| `pg_subs` | chat id, language for `/tips on` | `/tips off`, `/forget` |
| `pg_lists`, `pg_feed` | hosts only (admin lists, OpenPhish snapshot, 7 days) | admins, feed refresh |
| KV `pg:feed:meta` | feed size and refresh time | overwritten daily |
| tgcloud `kv` | `admin:ids`, `app:url` (set by `tasks/setup`) | owner |

**Never stored:** passwords, password hashes and full URLs. `/breach_sha1` deletes the user's message from the chat.

## Threat Model

| Threat | Mitigation |
|---|---|
| SSRF / drive-by through a user's link | Links are parsed with `new URL` and scored. **No fetch of a user URL anywhere.** The only outbound calls go to two fixed hosts (`api.pwnedpasswords.com`, OpenPhish's public feed on `raw.githubusercontent.com`). |
| Redirect chains hiding the target | Redirects are never followed. A shortener is reported as "destination hidden". |
| Password disclosure | In the Mini App the password is hashed with SHA-1 (WebCrypto) on the device, only a 5-character prefix is sent, and the matching runs in the browser. `Add-Padding` hides the size of the response. In chat, anything that is not a 40-hex SHA-1 is refused and the message is deleted. |
| Abuse and quota exhaustion | Per-user limits in D1 `counters` (Workers) and `cache.incr` (tgcloud): 10 checks or 10 breach lookups per 10 min, 5 reports per hour, 30 quiz answers per 10 min. Range responses are cached at the edge (`cacheTtl` 1 day). KV is written once a day. |
| False blocking and poisoning by reports | A report changes nothing by itself. Only an admin's **Block** button adds a host. Duplicate and decided reports are refused, and a user can report only their own checks. |
| Unauthorized admin actions | `/block`, `/allow`, `/unblock`, `/stats`, `/feed_refresh` and the Block/Ignore buttons check `ADMIN_CHAT_IDS` (tgcloud: `kv admin:ids`). An empty list closes them to everyone. |
| Mini App impersonation | The Workers endpoints run only after the engine verifies the signed `initData`. On tgcloud the platform verifies it (`ctx.initData.user`). The quiz answer key never goes to the client. |
| XSS / HTML injection in replies | Every host, reason and quiz text is escaped with `escapeHtml`. The Mini App uses `textContent` only, under a strict CSP with no inline script. |
| Secrets | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` and `ADMIN_TOKEN` are set with `wrangler secret`. `.dev.vars` is git-ignored. |

## Commands

| Command | Who | What |
|---|---|---|
| `/check <link>` | everyone | Verdict, score and reasons, with a 🚩 Report button |
| `/report <link>` | everyone | Report a host to the admins |
| `/breach` | everyone | Explains k-anonymity and opens the Mini App |
| `/breach_sha1 <40 hex>` | everyone | Breach check for a hash computed by the user |
| `/quiz` | everyone | "Phishing or legit?" with an explanation and a score |
| `/tips on\|off` | everyone | Daily security tip |
| `/block`, `/allow`, `/unblock <domain>` | admins | Manage the lists |
| `/stats`, `/feed_refresh` | admins | Last 7 days of checks and reports, and refresh the feed now |
| `/privacy`, `/forget` | everyone | Engine standard |

## Run & Deploy

```bash
# Workers (from bots/phish-guard/workers)
npx wrangler d1 create phish-guard-db          # put the id in wrangler.jsonc
npx wrangler kv namespace create CACHE         # put the id in wrangler.jsonc
npx wrangler queues create phish-guard-tasks
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npm run db:migrate:remote
npx wrangler deploy                            # then set PUBLIC_URL and deploy again
# from the repository root
npm run setup -- https://workers-lab-phish-guard.<account>.workers.dev bots/phish-guard/workers/.dev.vars

# tgcloud: Serverless access
cd bots/phish-guard/tgcloud
npx tgcloud login && npx tgcloud push && npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<id>.tgcloud.ai/" }'

# tgcloud: waitlist, run locally with a second test bot (from the repository root)
#   bots/phish-guard/tgcloud/.dev.vars.local: BOT_TOKEN=…, TEST_USER_ID=…, LOCAL_ADMIN=1
npm run dev:tgcloud -- phish-guard
```

## Limits

- The heuristics are explainable signals, not a guarantee. A brand-new phishing domain with no look-alike name, no
  lure words and HTTPS can score clean. That is why the reply says "no known red flags", never "safe", and why
  users can report.
- The brand list covers the most imitated TR and global brands. Extending it is a one-line change in `phish.ts`.
- The OpenPhish free feed lists only part of the active phishing URLs and is refreshed once a day.
- The local tgcloud runner cannot serve the Mini App. Its code is covered by the endpoint tests.
