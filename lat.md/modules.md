# Modules

Modules extend [[engine]] through [[workers-engine/src/engine/module.ts#defineModule]]
without modifying core webhook, middleware or security plumbing.

## The BotModule contract

[[workers-engine/src/engine/module.ts#BotModule]] lets a module declare:

- `name` — slug matching `/^[a-z][a-z0-9-]{1,39}$/` (unique across the bot).
- `commands` — `CommandSpec` entries with `tr` and `en` descriptions and optional `admin` flag.
- `register(registry)` — command, callback, text and conversation handlers.
- `tasks`, `schedules`, `endpoints`, `routes` — background queue jobs, cron handlers, Mini App endpoints and `/m/<module>/*` HTTP routes.
- `locales` — `tr` and `en` translation dictionaries merged into the bot's i18n store.
- `privacy(ctx)` and `forget(ctx, userId)` — hooks called by `/privacy` and `/forget`.
- `cleanup(ctx)` — retention hook invoked during the daily `0 3 * * *` sweep.

## Built-in basics module

[[workers-engine/src/modules/basics/index.ts#basics]] is always prepended by
[[workers-engine/src/engine/bot.ts#createBot]]. It provides `/start`,
auto-generated `/help`, `/whoami`, `/settings`, `/tz`, `/app`, `/link`, `/unlink`,
`/privacy`, `/forget`, `/cancel`, owner-only `/broadcast`, inline queries and
`my_chat_member` updates.

Use `ownerOnly()` (checks `ADMIN_CHAT_IDS` only) for bot-wide actions such as
`/broadcast` or `/announce`; use `adminOnly()` (allows `ADMIN_CHAT_IDS` or
group/channel admins via `getChatMember`) only for chat-scoped commands such as
`/subscribe` or `/topicid`.

## Example reminders module

[[workers-engine/src/modules/reminders/index.ts#reminders]] is the in-engine
reference showing the full contract: a `* * * * *` cron, `sendReminder` queue
task, `listReminders` endpoint, its own D1 migration and `privacy` / `forget` /
`cleanup` hooks.
