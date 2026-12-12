# Lab Hub

The lab hub is the instructor-owned `lab/hub/` deployment on
`workers.qrofessor.com`, built on [[engine]] and its [[tgcloud]] twin.

## Components

The hub combines a Workers bot, a Mini App and a Telegram Serverless twin on one shared task catalog.

- **Workers bot (`workers.qrofessor.com`):** `/tasks`, `/task <ID>`, `/github <username>`, `/status`, an HMAC-verified GitHub webhook posting pull requests to group topics, a daily digest and a live `rce-watch`.
- **Mini App (`/tg/app/`):** task catalog with "Reserve via PR" links and "My progress". Sign-in is Telegram `initData` inside Telegram; in a browser, the Telegram Login Widget or an email PIN behind Cloudflare Access.
- **tgcloud twin:** `/tasks`, `/task`, `/github`, `/status` and a catalog Mini App on Telegram Serverless; every six hours it copies `tasks.json` from `master` and `catalog.json` from the `catalog` branch into its database. It runs as its own bot, so it mirrors the hub rather than taking load off it.

## Catalog and reservations

Tasks are bundled from `tasks/tasks.json`; their status comes from `reservations/` on `master`.

Reservations are read from GitHub at one commit and cached in D1 (`hub_cache`, not KV, whose daily write quota is small) for five minutes; a push webhook expires the cache. When they cannot be read, no task is shown as free.

## One cron

The free plan allows five cron triggers per account, so the hub registers one, at 00, 03, 09 and 12 UTC: `rce-watch` at 00 and 12, the engine cleanup at 03, the digest at 09.

## Boundaries

`lab/` is the only folder permitted to hold the hub's public identifiers
(`workers.qrofessor.com`, hub bot username, group invite link, hub KV/D1/Queue
ids). Tokens and secrets are never committed.
