# Telegram Serverless (`tgcloud`)

Every `workers-lab` submission also ships a Telegram Serverless half under `bots/<slug>/tgcloud/`: the same idea,
running on Telegram's own infrastructure. It is **not** a Cloudflare Worker and does not share its API.
Official docs: [core.telegram.org/bots/serverless](https://core.telegram.org/bots/serverless). Limits:
[11 — Telegram Serverless Limits](11-telegram-serverless-limits.md).

## Cloudflare Workers vs Telegram Serverless

| Need | Workers half | tgcloud half |
|---|---|---|
| Bot API | engine context (`c.reply`) | `import { api } from 'sdk'` |
| Database | D1 and SQL migrations | `db` and `table()` in `schema.js`, then `tgcloud migrate` |
| Key-value | KV binding | `kv` (kept) and `cache` (may vanish) from `sdk` |
| Background work | Queues | `tasks/` and `tasks.enqueue` |
| Cron | `wrangler.jsonc` triggers | `"schedules"` in `tgcloud.jsonc` |
| Mini App backend | engine endpoints, you verify init data | `endpoints/`, the platform verifies it (`ctx.initData.user`) |
| Secrets and variables | `wrangler secret` | none: admin ids are stored in `kv` |
| Imports | npm packages | only `sdk` and files inside `tgcloud/` |

## Directory layout

```text
bots/<slug>/tgcloud/
  package.json
  tgcloud.jsonc            # only "static" (Mini App) and "schedules"
  app/                     # Mini App files (index.html, app.js)
  tgcloud/                 # everything that is deployed
    schema.js              # tables, with table() from 'sdk/db'
    lib/config.js          # your commands, privacy text and /forget hooks
    lib/engine/            # copy of the shared library: do not edit
    handlers/              # message.js, callback_query.js: export default (payload, ctx)
    endpoints/             # export default (input, ctx)
    tasks/                 # export default (input, ctx); tasks/setup.js is run once by you
  tests/*.test.mjs
```

A handler receives the update's payload (`message` or `callback_query`) and returns nothing special:

```js
import { api } from 'sdk';

export default async function (message) {
  await api.sendMessage({ chat_id: message.chat.id, text: 'Hello!' });
}
```

The template builds its handlers with `createBot` from `lib/engine/bot.js`, which adds `/help`, `/privacy`,
`/forget`, a rate limit and safe error replies.

## Shared library

Telegram deploys only what is inside `tgcloud/`, so the library in `workers-engine-tgcloud/tgcloud/lib/` is copied
into each project's `lib/engine/`. `npm run validate` fails when a copy differs; `npm run sync-tgcloud` refreshes it.

## Run it

Turn on **Serverless** for your second bot in `@BotFather`, then, from `bots/<slug>/tgcloud/` after `npm install`
at the repository root:

```sh
npx tgcloud login                 # paste the CLI access token, not the bot token
npx tgcloud push                  # code, schedules and the Mini App
npx tgcloud migrate               # create the tables
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

Always run `npm install` first: without it, `npx tgcloud` would look for an unrelated package of that name.

## Test without a bot

`npm test` loads your modules with in-memory fakes of `sdk` and `sdk/db`
(`workers-engine-tgcloud/testing/register.mjs`). The fakes cover only what this repository uses; `npx tgcloud run`
is the real test.

## Required features (20 points)

1. The same core commands as your Workers half, plus `/privacy` and `/forget`.
2. **At least 2 serverless features** used with purpose: a background task (queued or scheduled), a table in
   `schema.js`, or an endpoint with a Mini App.
3. The shared safety helpers: `escapeHtml`, the 64-byte button check, `rateLimit`, `requireAdmin`.
4. Unit tests under `tests/*.test.mjs` passing `npm run check`.
