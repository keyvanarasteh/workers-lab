# Workers Engine (`@workers-lab/engine`)

Students do not modify `workers-engine/` directly in their bot PR. Instead, `bots/<slug>/workers/module.ts` defines a `BotModule` and `worker.ts` mounts it via `createWorker([myModule])`.

## Module Anatomy

```ts
import { defineModule, UserError, escapeHtml } from '@workers-lab/engine';

export const myModule = defineModule({
  name: 'my-bot',
  commands: [
    { command: 'ping', description: { tr: 'Durum kontrolü', en: 'Health ping' } },
  ],
  register(r) {
    r.onCommand('ping', async (ctx) => {
      await ctx.reply(escapeHtml('pong'));
    });
  },
  privacy: {
    tr: 'Bu bot yalnızca ... saklar.',
    en: 'This bot only stores ...',
  },
  async forget(ctx) {
    // Delete all user rows from your D1 tables
  },
});
```

## Built-in `basics` Module

`createWorker` automatically prepends `basics`, giving every bot:

- `/start`, `/help` (auto-generated from all module commands), `/whoami`, `/settings` (TR/EN), `/tz`
- `/privacy` (aggregates every module's `privacy` notice)
- `/forget` (confirmation button → calls each module's `forget()` + deletes engine tables)
- `/broadcast` (owner-only via `ownerOnly()`, `ADMIN_CHAT_IDS` only), `/cancel`

> **Access control rule:** Use `ownerOnly()` for bot-wide actions (e.g. `/broadcast`, `/announce`) so group admins outside `ADMIN_CHAT_IDS` cannot trigger them; use `adminOnly()` only for chat-scoped settings (e.g. `/subscribe`, `/topicid`).

## Storage & Async Primitives

- **D1 Migrations:** copy `0001_engine.sql` and add module tables starting at `0100_<slug>.sql`.
- **KV (`CACHE`):** store short-lived deduplication keys, quotas, or cached feeds with explicit `expirationTtl`.
- **Queues (`TASKS`) & Cron (`schedules`):** enqueue background notifications (`max_retries: 0` for at-most-once delivery) and register cron jobs under `schedules: { '0 */12 * * *': ... }`.
- **Endpoints & Routes:** register Mini App JSON endpoints (`POST /tg/api/:name`) or custom HTTP routes (`/m/<module>/<path>`).
