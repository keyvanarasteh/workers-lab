# @workers-lab/engine

A bot-agnostic Cloudflare Workers engine for Telegram bots. It handles webhook
verification, `update_id` de-duplication, D1 sessions, rate limiting, i18n,
keyboards, conversations, background queues, cron fan-out and the Mini App.

Students do **not** edit `workers-engine/`. Build your bot as a module in
`bots/<slug>/workers/` and wire it with `createWorker([myModule])`.

## Quick start

```ts
import { createWorker, defineModule } from '@workers-lab/engine';

const myBot = defineModule({
  name: 'my-bot',
  commands: [{ command: 'ping', description: { tr: 'Test', en: 'Ping' } }],
  register(r) {
    r.onCommand('ping', (c) => c.reply('pong'));
  },
});

export default createWorker([myBot]);
```

## Module contract (`BotModule`)

`defineModule(spec)` accepts:

- `name` — unique kebab-case slug (`/^[a-z][a-z0-9-]{1,39}$/`).
- `commands` — `{ command, description: { tr, en }, admin? }[]` (included in `/help` and `setMyCommands`).
- `register(registry)` — register `onCommand`, `onCallback`, `onCallbackPrefix`, `onText`, `onConversation`, `onUpdate`, `setFallback`.
- `locales` — `{ tr?, en? }` translation dictionaries merged into the bot's i18n store.
- `tasks` — named queue handlers invoked by `c.enqueue(name, input)` (at-most-once, always acked).
- `schedules` — `{ [cron]: (c) => Promise<void> }` jobs fanned out by `scheduled()`.
- `endpoints` — `{ [name]: Endpoint }` Mini App API handlers at `POST /tg/api/:name`.
- `routes` — `{ method, path, handler }[]` mounted at `/m/<module><path>`.
- `privacy` — `{ tr, en }` line appended to `/privacy`.
- `forget(db, userId)` — deletes module data for `/forget`.
- `cleanup(c)` — retention sweep called during the daily `0 3 * * *` cron.

The built-in `basics` module is always prepended (`/start`, `/help`, `/whoami`,
`/settings`, `/tz`, `/app`, `/link`, `/unlink`, `/privacy`, `/forget`, `/cancel`,
`/broadcast` guarded by `ownerOnly()`). The optional `reminders` module is exported as an example.

> **When to use `ownerOnly()` vs `adminOnly()`:** Use `ownerOnly()` (requires `ADMIN_CHAT_IDS`) for bot-wide actions such as `/broadcast` or `/announce`. Use `adminOnly()` (allows `ADMIN_CHAT_IDS` or group/channel admins via `getChatMember`) only for chat-scoped commands such as `/subscribe`.

## Routes

| Method & Path | Purpose | Auth |
|---|---|---|
| `GET /` | Health check (`{ ok: true }`) | Public |
| `POST /tg/webhook` | Telegram webhook receiver | `X-Telegram-Bot-Api-Secret-Token` (`safeEqual`) |
| `POST /tg/api/:name` | Mini App & web API endpoints (`getProfile`, module endpoints) | `tma <initData>` or `Bearer <session>` |
| `GET /tg/app/*` | Mini App static assets | Public |
| `POST /tg/auth/telegram` | Login Widget exchange | Telegram HMAC signature |
| `GET /tg/auth/pin` | Cloudflare Access one-time PIN sign-in | Verified Access JWT (`404` if unconfigured) |
| `POST /tg/auth/pin/link` | Link Access e-mail with `/link` code | Verified Access JWT + same-origin JSON |
| `POST /tg/auth/logout` | End browser web session | `Bearer <session>` |
| `POST /admin/tg/setup` | Register webhook, command menus & menu button | `Authorization: Bearer <ADMIN_TOKEN>` |
| `GET /admin/tg/webhook` | Check webhook status (`inSync`) | `Authorization: Bearer <ADMIN_TOKEN>` |
| `/m/<module><path>` | Custom module HTTP routes | Module-defined |

## Bindings & environment (`Env`)

### Bindings (`wrangler.jsonc`)

- `DB` — D1 database (`migrations/0001_engine.sql` + module migrations from `0100_`)
- `CACHE` — KV namespace (webhook `update_id` de-duplication, module caches)
- `TASKS` — Queue producer/consumer (`max_retries: 0`)
- `ASSETS` — optional Workers Static Assets (`workers-engine/app`)
- `AI` — optional Workers AI binding

### Vars & secrets

| Name | Kind | Purpose |
|---|---|---|
| `PUBLIC_URL` | var | `https://...` origin of this Worker |
| `BOT_USERNAME` | var | Bot username without `@` |
| `ADMIN_CHAT_IDS` | var | Comma-separated Telegram user ids for admin commands |
| `ACCESS_TEAM_DOMAIN` | var (optional) | Cloudflare Access team domain for PIN sign-in |
| `ACCESS_AUD` | var (optional) | Cloudflare Access application AUD tag |
| `TELEGRAM_BOT_TOKEN` | secret | BotFather token |
| `TELEGRAM_WEBHOOK_SECRET` | secret | Random secret for `X-Telegram-Bot-Api-Secret-Token` |
| `ADMIN_TOKEN` | secret (optional) | Bearer token for `/admin/tg/*` (empty = closed) |
