# Evidence Vault (`WPT-08`)

- **Course:** MYO062 İleri Sızma Testi
- **Author:** Ufuk Babasız ([@ufuk888](https://github.com/ufuk888))
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & users

A pentest team collects evidence during an authorized engagement: scan outputs, screenshots, memory dumps and notes.
When a finding is disputed, the team has to prove three things: the evidence was not changed after it was
collected, who held it at each moment, and that it belongs to a target the client authorized. Evidence that sits in a
chat or on a USB stick proves none of this.

Evidence Vault is a Telegram bot for the engagement's admins (the pentest lead and testers in `ADMIN_CHAT_IDS`):

1. The lead opens an **engagement** and writes its **scope** (host names, `*.domain`, IPs, CIDRs).
2. A tester **seals** evidence with its SHA-256 digest. The Workers half can also store the file itself. Evidence can
   only be attached to an in-scope target.
3. Each piece of evidence gets a **hash-chained chain of custody**. Every link hashes the previous link and the sealed
   digest, so editing any past link breaks every later link.
4. Custody moves in **two steps**: the holder asks, and the named recipient accepts with a button.
5. A client or reviewer gets a **signed, expiring, use-counted link** (Workers half), never chat access.
6. Every action, and every **refused** action, goes into an **append-only audit log**.

## Architecture

```mermaid
flowchart LR
  Admin["Admin in Telegram"] -->|/engagement /scope_add /seal /upload| W["Workers: @workers-lab/engine + evidence-vault module"]
  W -->|scope check: fail closed| D1[(D1: ev_engagements, ev_scope)]
  W -->|SHA-256 digest + chain link| D1C[(D1: ev_items, ev_custody, ev_audit)]
  W -->|file bytes ≤ 5 MB, TTL| KV[(KV: ev:blob:id)]
  W -->|tamper found| Q[[Queue: evAlert]] --> Admins["All admins"]
  Admin -->|/transfer| W -->|Accept / Reject buttons| Recipient["Recipient admin"]
  Admin -->|/share| W -->|HMAC-signed URL| Reviewer["Reviewer"] -->|GET /m/evidence-vault/r/...| W
  Cron["Cron 03:00 UTC"] -->|retention cleanup| D1C
  Admin2["Admin in Telegram"] -->|/seal /note /verify_custody| T["tgcloud: handlers + schema.js"]
  T --> S[(schema.js tables)]
  T -->|tasks.enqueue alert| A["tasks/alert.js"]
  MiniApp["Mini App"] -->|endpoints/vault.js, initData| T
```

## Commands

Every command is **admin only** (`ADMIN_CHAT_IDS` on Workers, `kv admin:ids` on tgcloud) and rate limited to
20 vault actions per 10 minutes per admin. Refusals are audited.

| Command | Workers | tgcloud | What it does |
|---|:-:|:-:|---|
| `/engagement <code> <title>` | ✅ | ✅ | Creates an engagement. Its scope starts **empty**. |
| `/scope_add <code> <entry>` / `/scope_remove` / `/scope <code>` | ✅ | ✅ | Manages the scope allow-list: `host`, `*.domain`, IP, CIDR (`/8` or narrower). |
| `/seal <code> <target> <sha256> <label>` | ✅ | ✅ | Seals a digest that was computed locally (`sha256sum`, `Get-FileHash`). |
| `/upload <code> <target> <label>` + a file | ✅ | — | Downloads the file once (≤ 5 MB), hashes it, keeps it in KV and seals the digest. |
| `/note <code> <target> <text>` | — | ✅ | Seals a text note. Only the SHA-256 is kept, never the text. |
| `/evidence [code]` | ✅ | ✅ | Lists the latest 10 items with a 🔎 verify button. |
| `/verify_custody <id> [sha256 \| text]` | ✅ | ✅ | Walks the chain from the genesis and re-checks the content. A tamper alerts every admin. |
| `/transfer <id> <user_id>` | ✅ | ✅ | Holder asks; only the named recipient can **Accept** (four-eyes). |
| `/share <id> [minutes]` | ✅ | — | Signed reviewer link: 5–60 min, at most 3 opens. |
| `/audit_log [id]` | ✅ | ✅ | The last 15 audit rows (who, what, target, outcome, when). |
| `/privacy`, `/forget` | ✅ | ✅ | From the engines. `/forget` deletes everything this admin stored. `/cancel` (engine) stops a pending `/upload`. |

## Rules of Engagement (MYO062)

**In scope:** only the targets an admin writes into an engagement's scope with `/scope_add`. These are the
student's own `os-lab` VMs (for example `10.10.0.0/24`, `*.lab.example.test`) or systems with written
authorization. A target is only a **label** on evidence: it must be inside the scope, or the seal is refused.

**Never touched:** the vault **never connects to any target**. It does not scan, probe, brute-force, exploit or
send traffic from Cloudflare or Telegram Serverless. All active testing happens on the tester's own lab machines,
and only its results (digests or files) reach the bot. Targets outside the scope, and any target while the scope is
empty, are refused and audited (`refused_out_of_scope` / `refused_empty_scope`).

**Findings and reporting:** evidence is visible only to admins. Reviewers see one item through a signed link
that expires (≤ 60 min) and is used up after 3 opens. Every open is audited. Tamper findings are queued to every
admin. `/forget` and the 90-day retention cleanup delete evidence, chains, links and audit rows.

### How the five pentest rules are met

| Rule | How | Where it is tested |
|---|---|---|
| 1. Scope first, fail closed | `checkScope()` before every seal and upload (again when the file arrives); `inScope([])` is always false | `empty scope refuses…` (both halves) |
| 2. Passive / lab-only | No outbound request to any target exists in the code; the only fetches are Telegram's own file API | code review |
| 3. Rules of Engagement | This section | — |
| 4. Private evidence & cleanup | Admin-only commands, callbacks and Mini App endpoint; `/forget` + nightly retention | `a non-admin is refused…`, `/forget deletes…`, `cleanup…` |
| 5. Audit log & rate limit | `ev_audit` is insert-only (`who`, `what`, `target`, `outcome`, `when`), refusals included; D1 `counters` / `cache.incr` limits | `…the refusal is audited`, reviewer-link test |

## Data stored

See `dataStored` in [`bot.json`](bot.json). In short:

- **Workers D1:** engagements, scope entries, evidence metadata (id, target label, label, SHA-256, size, holder), custody
  links, transfer requests (24 h), reviewer links (≤ 60 min), audit log. All carry Telegram user ids, never names.
- **Workers D1 (short-lived):** `ev_forgets` (admin id + time, 1 day) and `ev_purge` (random blob ids of forgotten
  files until the nightly KV delete).
- **Workers KV:** uploaded evidence bytes `ev:blob:<id>`, one write per upload, expiring with the retention period.
  A refused KV write (daily quota) is caught: the digest is still sealed, and the admin is told.
- **tgcloud:** the same tables in `schema.js`, but **digests only**. No file bytes and no note texts are stored.
  Admin ids are in `kv admin:ids`, and rate-limit counters are in `cache` for 10 minutes.

`/forget` deletes every item the admin sealed (with its chain, transfers and links), their scope entries and audit
rows, and every engagement they opened with all of its scope (a re-created code starts empty). An engagement a
teammate's evidence still uses stays for the team, with the creator id cleared. On Workers the forget runs as one
atomic batch; uploaded bytes are queued in `ev_purge` and deleted from KV by the next nightly run (no row or route
reaches them after the forget), and a one-day tombstone (`ev_forgets`) stops an upload already in flight from
writing afterwards. tgcloud has no transactions: each step is idempotent, so sending `/forget` again finishes an
interrupted run. Because the chain of custody is only as permanent as the retention period, export an
`/audit_log` and the reviewer JSON before the engagement closes.

## Threat model

| Threat | Control |
|---|---|
| Someone edits a digest, the item's target / label / engagement, its holder or a custody row in the database | Each link binds `prev_hash ∣ id ∣ seq ∣ action ∣ actor ∣ holder ∣ at ∣ sealed digest ∣ engagement ∣ target ∣ label`; the holder on the item must equal the last link's holder. `/verify_custody` re-walks from the genesis and reports the first broken link. |
| Someone with database write access recomputes a whole forged chain | Workers: every link is an HMAC-SHA256 under `VAULT_LINK_SECRET` (`custody∣` domain, separate from the `review∣` links), which a database writer does not hold. tgcloud has no secrets, so each seal and transfer reply carries the chain head: an anchor outside the database to compare with. Rows sealed before this change verify as legacy and say they are not keyed. |
| The stored file is swapped or deleted | Verification always recomputes the SHA-256 of the KV bytes (a claimed digest is checked in addition, never instead). A mismatch alerts all admins through the queue, or directly if the queue refuses. A reviewer link that finds tampering alerts the admins and withholds the file (409). |
| Race and partial writes | On Workers, the item, its genesis link and the audit row are one atomic D1 batch, written only while the matched scope entry still exists; a transfer's holder compare-and-set, link and audit row are one batch too. tgcloud orders its writes so a stop is visible (holder ≠ last link) and re-checks the scope entry after writing. A failed seal deletes the KV bytes it just stored. |
| Evidence attached to an unauthorized target | Scope allow-list, fail closed. CIDRs wider than `/8` are rejected. `*.domain` does not match the apex or look-alikes (`evil-lab.acme.test`). |
| Non-admin reads or writes evidence | Every command, callback, the Mini App endpoint (`initData` user) and transfer approval checks the admin list. Refusals are audited, and so are unknown engagements and malformed input (`refused_no_engagement`, `refused_invalid`). |
| Custody taken without consent | Only the holder can start a transfer, and only the named admin recipient can accept. Requests expire in 24 h. A stale request (holder changed) is refused. Double presses race safely: the request is claimed atomically (`DELETE … RETURNING` on Workers, `cache.incr` on tgcloud) and custody moves with a compare-and-set on the holder. |
| Reviewer link forged, replayed or leaked | HMAC-SHA256 over `link id ∣ expiry` with `VAULT_LINK_SECRET`, constant-time compare, checked before any database write. Forged links share one capped audit counter (10 rows a minute), so random links cannot flood D1. Expiry ≤ 60 min. Atomic `uses < max_uses` update (3 opens). Rate limit per valid link. `no-store`, `no-referrer`, `noindex`, `nosniff`, a sandboxing CSP. The reviewer sees no Telegram ids. No secret means links are off. |
| HTML injection in labels, targets, ids | Every user value goes through `escapeHtml`; ids and codes are format-checked. |
| Flooding / quota exhaustion | 20 vault actions per 10 min per admin (D1 `counters` / `cache.incr`), the 🔎 button included. The nightly cleanup sweeps the vault's own counter rows. Uploads ≤ 5 MB. One KV write per upload. No polling. |
| Webhook spoofing, duplicate updates | Engine: secret-token check and update de-duplication on Workers; platform-verified updates on tgcloud. |

## Run & deploy

### Workers

```sh
cd bots/evidence-vault/workers
cp .dev.vars.example .dev.vars          # fill in locally, never commit
npm run db:migrate:local
npm run dev
```

Deploy: create the D1 database, KV namespace and queue, and put their ids in `wrangler.jsonc` (the
`REPLACE_WITH_…` placeholders). Then:

```sh
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put VAULT_LINK_SECRET
npm run db:migrate:remote
npm run deploy
```

Set `ADMIN_CHAT_IDS` to your numeric Telegram id, and run `npm run setup -- <worker-url> bots/evidence-vault/workers/.dev.vars` from the repo root.

### Telegram Serverless (second bot)

```sh
cd bots/evidence-vault/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID] }'
npx tgcloud status
```

While on the waitlist: `bots/evidence-vault/tgcloud/.dev.vars.local` (git-ignored) holds the test bot's token,
then run `npm run dev:tgcloud -- evidence-vault` from the repo root. `LOCAL_ADMIN=0` shows the refusal path, and
`LOCAL_ADMIN=1` shows the admin commands.

### Demo script

```text
/engagement acme ACME internal lab
/seal acme web.lab.acme.test <sha256> nmap   → refused: scope is empty
/scope_add acme *.lab.acme.test
/seal acme scanme.nmap.org <sha256> nmap     → refused: not in scope
/seal acme web.lab.acme.test <sha256> nmap   → sealed
/verify_custody <id> <sha256>                → intact
/verify_custody <id> <other sha256>          → MISMATCH, admins alerted
/audit_log                                   → every step above, refusals included
```

### Demo video

[youtu.be/GrnyAie2sbQ](https://youtu.be/GrnyAie2sbQ) (3:38, Turkish captions): the Workers bot live on Cloudflare,
the Cloudflare dashboard (bindings, queue, cron), the tgcloud twin on the local runner and the Serverless waitlist
screen.

## Limits

- Workers stores files up to 5 MB in KV (no R2, which needs a payment method on the free plan). Larger evidence is
  sealed by digest with `/seal`.
- tgcloud keeps digests only. The platform documents no WebCrypto, so the chain uses a bundled SHA-256.
- Scope supports host names, `*.domain`, IPv4 and IPv6 addresses and CIDRs on both halves (tgcloud stores IPv6 in its
  canonical RFC 5952 form).
- The tgcloud schema API declares no indexes; its tables stay small (admins only, 90-day retention). Workers has an
  index on `created_at` for the latest-evidence lists.
- Four-eyes transfers need at least two admins. With one admin, a transfer is refused by design.
- The chain proves integrity inside the vault, not the time a file was created on the tester's machine.
