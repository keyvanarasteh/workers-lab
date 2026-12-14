# Surface Lens (`WPT-20`)

- **Course:** MYO062 — İleri Sızma Testi / Advanced Penetration Testing (Original Vision Track — Issue [#100](https://github.com/keyvanarasteh/workers-lab/issues/100))
- **Author:** Mahmut Çirka (`@mahmutcirka`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Vision

Web and client-side penetration tests require consistent, repeatable checks across every in-scope HTTP response for **CSP bypass gadgets**, **CORS reflection/null-origin bugs**, **weak `Set-Cookie` session flags**, and **passive information disclosure**—alongside passive HTTP snapshots exported from local `os-lab` VMs. Ad-hoc scripts frequently lack strict scope allow-lists, leak raw cookies/tokens into logs, or blur passive vs. active boundaries.

**Surface Lens** provides a strict **fail-closed, scope-gated, passive-only** web attack-surface workbench on both Cloudflare Workers and Telegram Serverless:

1. **Fail-Closed Scope Engine (`/scope`, `/roe`)**: Empty scope allow-list blocks **zero-exception** all `/inspect`, `/ingest`, and scheduled checks. Supports public domains (`app.example.com`), wildcards (`*.example.com`), and ingest-only local lab labels (`lab:dvwa-vm`).
2. **Passive Single-GET Surface Audit (`/inspect`)**: Performs a single passive `GET` (`redirect: 'manual'`, `isPublicTarget`) strictly on in-scope public hosts and runs 4 deterministic analyzers (CSP bypass gadgets, CORS & COOP/CORP, redacted `Set-Cookie` flags, passive header leaks).
3. **HMAC-Signed Local `os-lab` Ingest (`POST /m/surface-lens/ingest`)**: Local Linux/Windows/Android `os-lab` VMs send sanitized passive response summaries signed with HMAC-SHA256; Surface Lens verifies scope, strips `Cookie`/`Authorization`/secret values automatically, stores confidential findings in D1, and alerts admins via Queues (`max_retries: 0`).
4. **Confidential Findings & Audit Log (`/findings`, `/auditlog`, `/report`)**: Findings and immutable audit logs (`who`, `action`, `target`, `decision`, `timestamp`) are accessible only to `ADMIN_CHAT_IDS`, with inline triage callbacks (`Confirm`, `False Positive`, `Resolved`) and sanitized Markdown export.
5. **Surface Lens Workbench Mini App**: Includes scope management, an **offline CSP/CORS/Set-Cookie sandbox** (zero outbound requests), findings triage board, and audit log viewer.

## Rules of Engagement (RoE — MYO062 Mandatory)

- **In Scope:** Only targets explicitly added by the authorized owner via `/scope add <domain|*.domain|lab:name>` that you own or have written authorization to test. When the scope allow-list is empty, **zero** target operations are allowed (fail-closed).
- **Never Touched / Strictly Forbidden:**
  - Any host, subdomain, or IP not present in `sl_scope`.
  - Any RFC1918, loopback, link-local, `.local`, `.internal`, or raw IP literal from cloud `fetch()` (`isPublicTarget` enforced).
  - Port scanning, directory brute-forcing, credential stuffing, active fuzzing, exploitation payloads, redirect chasing, or traffic flooding from Cloudflare Workers or `tgcloud`.
- **Active Lab Testing Boundary:** Active testing runs **exclusively** inside the student's isolated local `os-lab` VMs; only passive HTTP header summaries are pushed to `POST /m/surface-lens/ingest` with HMAC-SHA256 authentication.
- **Evidence Handling & Reporting:** Raw `Set-Cookie` values, `Authorization`, `Cookie`, `x-api-key`, and bearer/JWT tokens are stripped prior to persistence (`[REDACTED]`). Findings are readable only by `ADMIN_CHAT_IDS`, automatically purged after 30 days, and immediately wiped by `/forget`.

## Architecture

```mermaid
flowchart LR
  TG[Authorized Admin / Mini App] -->|Webhook / tma initData| W[Cloudflare Workers @workers-lab/engine]
  TG -->|Bot API / Serverless.call| TC[Telegram Serverless tgcloud]
  LAB[Local os-lab VM] -. HMAC-SHA256 Passive Summary .-> W
  W --> GATE{Fail-Closed Scope & isPublicTarget}
  GATE -->|DENY| LOG[(D1: sl_audit_log)]
  GATE -->|ALLOW Single Passive GET| TARGET[In-Scope Public Target]
  W --> D1[(D1: sl_scope, sl_snapshots, sl_findings, sl_audit_log)]
  W --> KV[(KV: 6h Sanitized Markdown Cache)]
  W --> Q[Queues: max_retries=0 Alerts]
  TC --> TDB[(tgcloud SQLite schema.js)]
  TC --> TT[tgcloud tasks: driftWatch, alert, cleanup]
```

## Commands

| Command | Access | Description |
|---|---|---|
| `/scope add\|list\|remove <entry>` | Owner / Admin | Manage fail-closed engagement scope (`domain`, `*.domain`, `lab:name`) |
| `/roe` | Public | Display Rules of Engagement, active scope, and passive boundaries |
| `/inspect <https://...>` | Owner / Admin | Scope-gated single passive GET CSP/CORS/Cookie audit |
| `/findings [host]` | Owner / Admin | List & triage confidential findings (inline buttons) |
| `/auditlog` | Owner / Admin | Inspect immutable target-action audit trail |
| `/report <host>` | Owner / Admin | Export sanitized Markdown pentest finding report |
| `/privacy`, `/forget` | Public | Engine privacy disclosure and complete user data wipe |

## Data Stored & Privacy

- `sl_scope`: authorized scope entries (`entry`, `kind`, `added_by`, `last_score`, timestamps).
- `sl_snapshots`: redacted response headers JSON (zero cookie/auth values), score, grade (30-day retention).
- `sl_findings`: confidential passive findings (`code`, `severity`, `title`, `detail`, `remediation`, `status`, 30-day retention).
- `sl_audit_log`: immutable target-action trail (`actor_id`, `action`, `target`, `decision`, `detail`, `created_at`, 30-day retention).
- KV cache: `sl:report:<target>` (6h TTL) with `try/catch` refused-write guard; zero per-request KV writes.
- `/forget` deletes all user-owned records from `sl_scope`, `sl_snapshots`, `sl_findings`, and `sl_audit_log`.

## Threat Model & Security Controls

1. **Scope First (Fail Closed):** Empty scope refuses 100% of `/inspect`, `/ingest`, `/report`, and cron runs; every refusal is recorded in `sl_audit_log`.
2. **Confidentiality & Redaction:** All mutating commands, findings, audit logs, and Mini App endpoints require `ADMIN_CHAT_IDS` (`ownerOnly` / `isAdmin`). Raw secrets/cookies are stripped before D1 writes.
3. **HMAC-Authenticated Ingest:** `POST /m/surface-lens/ingest` fails closed if `INGEST_HMAC_SECRET` is unset and verifies `X-SurfaceLens-Signature` in constant time (`safeEqual`).
4. **Quota & Secret Hygiene:** Zero secrets or student numbers in git (`npm run scan-secrets`), placeholder IDs in `wrangler.jsonc`, zero per-request KV writes, bounded Cron (`<= 4` domains / 6h), `< 10 ms` CPU.

## Run & Deploy

```bash
# Cloudflare Workers
cd bots/surface-lens/workers
cp .dev.vars.example .dev.vars
npx wrangler d1 migrations apply DB --local
npm run dev

# Telegram Serverless (tgcloud — use a SECOND bot token)
cd bots/surface-lens/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

## Limits

- Passive header inspection does not execute client-side JavaScript or test authenticated business logic—use local `os-lab` VMs for active testing and ship sanitized passive summaries via `/m/surface-lens/ingest`.
- Cloudflare Free Plan limits KV writes to 1,000/day and Cron triggers to 5/account; all per-request counters stay in D1 / `cache.incr` and KV is used only for guarded on-demand report caching.
