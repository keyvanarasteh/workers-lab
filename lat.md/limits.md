# Free Plan Limits

The quotas of Cloudflare's free plan that shape the engine and the hub. Full tables and sources are in `knowledge/10-cloudflare-free-limits.md`.

## Per invocation

Ten milliseconds of CPU, 50 external subrequests and 50 D1 queries bound each request, cron run and queue batch.

Long work is split into batches that re-enqueue themselves, as the engine's broadcast task does. The `rce-watch` alert task is not split yet.

## Per day

KV writes are the tightest daily quota: 1,000 for the whole account, so update de-duplication, rate limits and the hub's reservation snapshot live in D1.

Also 100,000 Worker requests, 100,000 D1 rows written and 10,000 queue operations. They reset at 00:00 UTC and are shared by all Workers of an account. A failed cache write must not fail a command, so [[lab-hub#Lab Hub#Catalog and reservations]] logs it and continues.

## Per account

Five cron triggers and fifty Zero Trust users are the two account-wide caps the course can reach.

The hub uses one cron trigger, see [[lab-hub#Lab Hub#One cron]].

## Usage report

`scripts/lib/cf-usage.mjs` compares the account's analytics with these limits; `npm run usage` prints it, and nothing schedules it.

A value that cannot be read is `unknown`, never `ok`. A daily quota also warns when today's pace would pass it before 00:00 UTC.

## Telegram Serverless

Telegram publishes per-call limits but no CPU, storage or daily quotas; the table is in `knowledge/11-telegram-serverless-limits.md`.

The ones that shape code: tasks run at most once, up to 24 hours ahead and 10 per run; `kv` values up to 64 KB;
`fetch` responses up to 30 MB; no secrets.

## Quota & Serverless-first rules (mandatory)

Every engine change and student module MUST follow these rules so shared Cloudflare Free Tier quotas are never exhausted:

1. **Never use Cloudflare KV for rate limits, per-request counters, or hot-path writes.**
   - Cloudflare KV caps the entire account at **1,000 writes/day**. Use D1 atomic `counters` (`INSERT ... ON CONFLICT ... RETURNING`) in Workers (`workers-engine/src/core/ratelimit.ts`) and `cache.incr()` in Telegram Serverless (`workers-engine-tgcloud/tgcloud/lib/ratelimit.js`).
   - Reserve Cloudflare KV strictly for low-churn cached reads where a failed write logs and continues.
2. **Serverless-first for static catalogs and non-secret Mini App reads.**
   - Handle static metadata/catalogs, `cache.incr()` rate limits, and non-secret cached tables directly in `tgcloud/` (`schema.js` + `db`); never bridge them to a Cloudflare Worker (`fetch` still costs 1 Worker request).
   - Bridge to Cloudflare Workers only when Worker secrets, external Gateway/Access routes, or `AGENT`/`CORE` bindings are strictly required.
3. **Keep secrets strictly on Cloudflare Workers.**
   - `tgcloud` has no secret `env` bindings; never store API keys, tokens, or unredacted credentials in Serverless DB or `tgcloud` responses.
