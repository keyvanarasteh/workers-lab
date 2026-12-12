# @workers-lab/engine-tgcloud

Shared library and test fakes for the Telegram Serverless half of a bot. Guide: `knowledge/06-tgcloud.md`.

- `tgcloud/lib/` — `bot.js` (command router with `/help`, `/privacy`, `/forget`), `setup.js`, `admin.js`,
  `ratelimit.js`, `keyboard.js`, `format.js`, `validate.js`, `privacy.js`.
- `testing/` — in-memory `sdk` and `sdk/db` for `node --test`.

Telegram deploys only what is inside a project's `tgcloud/`, so `npm run sync-tgcloud` copies `tgcloud/lib/` into
every project's `tgcloud/lib/engine/`, and `npm run validate` fails when a copy differs. The full example to copy
is `bots/_template/tgcloud/`.
