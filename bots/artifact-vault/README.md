# Artifact Vault (`WRK-01`)

- **Course:** BGT207 Firewall Solutions
- **Author:** İlknur Bağcı([@ilknurbagci](https://github.com/ilknurbagci))
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)
- **Proof video:** https://drive.google.com/file/d/1k8WoRqj0p_jK305j7zCvHIFlW2zePkgV/view?usp=sharing

## Problem

When teams, students, or small offices share small build artifacts, logs, or configuration snippets over chat apps like Telegram, the files stay permanently accessible in message history with no built-in way to verify whether the file was altered or to revoke access after a single download.

**Artifact Vault** adds a lightweight, integrity-first vault layer inside Telegram:

1. **Controlled uploads (≤ 512 KB):** accepts small files directly in chat and strictly rejects oversized uploads.
2. **SHA-256 integrity checks:** automatically computes a SHA-256 digest on upload so recipients can verify authenticity later with `/verify <id> <sha256>`.
3. **Single-use, expiring download links:** serves artifacts through a dedicated `/download/<token>` route in `worker.ts` that invalidates the token after first use or expiration.
4. **Data minimization:** users can list their artifacts and wipe their entire record with `/forget` at any time.

## Architecture

```mermaid
flowchart LR
  U[User in Telegram] -->|/ping, /list, /verify, /forget, file| W[Worker: worker.ts + module.ts]
  W --> V[Size check <= 512 KB<br/>SHA-256 digest]
  W --> KV[(KV: artifact metadata &<br/>one-time download tokens)]
  U2[Recipient Browser] -->|GET /download/:token| W
  W -->|single-use & expiring check| KV
  subgraph tgcloud twin
    T[lib/config.js handlers] --> S[(schema.js: users, artifacts)]
    T --> TS[tests/bot.test.mjs]
  end
```

- **Workers serverless features (`sealbox_cf_bot`):**
  - `workers/worker.ts` intercepts `/download/<token>` requests before delegating bot updates to `@workers-lab/engine`.
  - Enforces a **512 KB** maximum file size on incoming documents.
  - Calculates **SHA-256** checksums using WebCrypto (`crypto.subtle.digest`).
  - Issues **single-use, expiring** download tokens backed by Cloudflare storage (`wrangler.jsonc` uses `REPLACE_WITH_...` placeholders in the repository).
  - Supports `/ping`, `/list`, `/verify <id> <sha256>`, and `/forget`.
- **tgcloud features (`keepsafe_tg_bot`):**
  - `tgcloud/tgcloud/schema.js` defines the `users` and `artifacts` tables.
  - `tgcloud/tgcloud/lib/config.js` implements the matching commands (`/ping`, `/list`, `/verify`, `/forget`) and user data deletion hooks using `eq` queries compatible with `sdk/db`.
  - `tgcloud/tests/bot.test.mjs` verifies `/ping` HTML escaping, user tracking, `/forget` deletion, and 180-day cleanup.
  - Live `tgcloud` deployment is currently blocked by the **Telegram Serverless beta waitlist** (see [`docs/waitlist.png`](docs/waitlist.png)).

## Data Stored

| Where | What | Deleted by |
| :--- | :--- | :--- |
| Workers storage | user id, artifact metadata, SHA-256 hash, one-time download token & expiry | `/forget`, token consumption/expiry |
| tgcloud `users` | `userId`, display name, last seen timestamp | `/forget`, 180-day cleanup |
| tgcloud `artifacts` | `id`, `userId`, file metadata, SHA-256 hash | `/forget` |

**Never stored in repository:** bot tokens, `.dev.vars`, `.dev.vars.local`, or live 32-hex Cloudflare resource IDs.

## Threat Model

| Threat | Mitigation |
| :--- | :--- |
| Storage exhaustion / DoS via large files | Uploads strictly capped at **512 KB**; larger files are rejected before storage. |
| Tampered or corrupted artifacts | Every uploaded file receives a **SHA-256** hash that can be verified via `/verify <id> <sha256>`. |
| Permanent public link exposure | Download URLs use random tokens that **expire automatically** and are invalidated after **a single use**. |
| Unauthorized cross-user access | `/list` and `/verify` filter strictly by the caller's `message.from.id`. |
| HTML / XSS injection in bot replies | User display names and dynamic values are escaped before rendering (verified by `bot.test.mjs`). |
| Secret leakage | Real tokens live only in ignored `.dev.vars` / `.dev.vars.local` files; `wrangler.jsonc` uses `REPLACE_WITH_...` placeholders. |

## Commands

| Command | Who | What |
| :--- | :--- | :--- |
| `/ping` | everyone | Health check and user registration (HTML-escaped name) |
| `/list` | everyone | List artifacts stored by the current user |
| `/verify <id> <sha256>` | everyone | Verify the SHA-256 digest of one of your artifacts |
| `/forget` | everyone | Delete your user record and all stored artifacts |
| *(send a file ≤ 512 KB)* | everyone | Store artifact, compute SHA-256, return single-use `/download/<token>` link |

## Telegram Serverless Waitlist

Live deployment of `keepsafe_tg_bot` via `tgcloud` is paused because the BotFather account is on the **Telegram Serverless beta waitlist**:

![Telegram Serverless Waitlist](docs/waitlist.png)

## Run & Deploy

```bash
# Repository checks (from repository root)
npm install --no-package-lock
npm run typecheck
npm test
npm run validate

# Workers (from bots/artifact-vault/workers)
# Create KV namespace and put the real ID locally (do NOT commit real IDs)
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
npx wrangler deploy

# tgcloud (once Serverless beta access is granted)
cd bots/artifact-vault/tgcloud
npx tgcloud login && npx tgcloud push && npx tgcloud migrate
```

## Verification Summary

- **`npm run typecheck`:** passed (`0` errors)
- **`npm test`:** passed (`124/124` tests passing)
- **`npm run validate`:** passed (`validate: ok (2 bot(s), 12 reservation(s))`)

## Limits

- File uploads are capped at **512 KB** to stay within lightweight serverless constraints.
- Live `tgcloud` deployment is pending Telegram Serverless beta access; the `tgcloud` half is verified through the repository unit tests (`tests/bot.test.mjs`).
- Single-use download links are meant for small artifact handoffs, not long-term archival storage.
