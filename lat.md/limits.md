# Free Plan Limits

The quotas of Cloudflare's free plan that shape the engine and the hub. Full tables and sources are in `knowledge/10-cloudflare-free-limits.md`.

## Per invocation

Ten milliseconds of CPU, 50 external subrequests and 50 D1 queries bound each request, cron run and queue batch.

Long work is split into batches that re-enqueue themselves, as the engine's broadcast task does. The `rce-watch` alert task is not split yet.

## Per day

KV writes are the tightest daily quota: 1,000, one per Telegram update plus every cache refresh.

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
