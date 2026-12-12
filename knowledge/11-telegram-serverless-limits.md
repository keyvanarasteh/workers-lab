# Telegram Serverless Limits

Checked on **2026-12-12** against the official page [core.telegram.org/bots/serverless](https://core.telegram.org/bots/serverless)
and the SDK reference shipped with `@tgcloud/cli` 0.3.0 (`npm` package; `docs/tgcloud-sdk.md` in a new project).
The platform is new and changes: check both again before relying on a number.

## What the runtime does not have

- No npm packages, no filesystem. A module sees only `sdk` (`sdk/db`, `sdk/api`, `sdk/fetch`, `sdk/tasks`, ...) and
  other modules inside `tgcloud/`.
- **No environment variables or secrets** are documented. Do not put an API key in the code of a public repository.
- No timers (`setTimeout`). "Later" is always a background task.
- No network except `sdk`'s `fetch` and the Bot API.
- No documented `TextEncoder`, `URL` or `Buffer`: this repository avoids them. Bytes are `Uint8Array`.
- No foreign keys: `.references()` and `foreignKey()` throw.
- `tgcloud.jsonc` accepts only `static` and `schedules`.

## Background tasks and schedules

| Limit | Value |
|---|---|
| Delivery | at most once, never retried |
| Furthest ahead a task can be queued | 24 hours |
| Tasks queued by one module run | 10 (SDK reference) |
| Task id, listing, cancelling | none |
| Cron | 5 fields, always UTC, one-minute granularity; schedules only in `tgcloud.jsonc` |
| Scheduled runs of one bot | one at a time; a tick is skipped while the previous run is unfinished; no backfill |
| Schedule name | 1–64 of `A-Z a-z 0-9 _ -` |

## `cache` and `kv`

| Limit | Value |
|---|---|
| Key | 1–128 characters of `A-Z a-z 0-9 _ - . : /` |
| Value | JSON, up to 64 KB; not `null`, `NaN`, binary, `Map` or `Set` |
| `ttl` | 1 second to 30 days; `cache` without `ttl` lasts at most 30 days, `kv` forever |
| `getMany` | 100 keys |
| `list` / `entries` page | 1,000 / 100 |
| Consistent reads and listings | rate limited (`RATE_LIMITED` with `retry_after`; rate not published) |
| Full storage | `cache` drops old values; `kv` refuses writes that need new space |

## HTTP, files and the Bot API

| Limit | Value |
|---|---|
| `fetch` response | 30 MB in total, read as text (also when streamed) |
| Upload through `api` | 50 MB per file, 10 MB per photo |
| Download (`getFileContent`, `getFileStream`) | 20 MB |
| `callback_data` | 64 bytes (Bot API) |
| Flood control | `BotApiError` with `parameters.retry_after` |

## Database and Mini App

| Limit | Value |
|---|---|
| One batch `insert` | capped by SQLite's variable limit (rows × columns): write in chunks |
| Endpoint input and output | JSON objects; callable only from the bot's Mini App, with init data the platform verifies |
| Static hosting rules | 50 header rules, 20 headers each, values up to 1,024 characters; 50 `immutable` patterns; 50 redirects |
| Do not set | `X-Frame-Options` or a restrictive `frame-ancestors` (Telegram Web uses an iframe) |

## Not published

No figure was found for: CPU time or wall time of one run, memory, invocations per day, database size, total `kv`
and `cache` size, number of schedules or queued tasks, module size, static site size, or price. Do not assume
"unlimited": design for small batches, and treat a refused call as normal.

Cloudflare's numbers are separate: see [10 — Cloudflare Free Plan Limits](10-cloudflare-free-limits.md).
