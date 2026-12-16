# WPT-03 — Passive Recon (MYO062)

Scope-gated passive reconnaissance pipeline for authorized penetration testing engagements, implemented on both **Cloudflare Workers** (`workers/`) and **Telegram Serverless** (`tgcloud/`).

## Rules of Engagement (RoE) & Safety Boundaries
- **Scope-first (Fail-Closed):** If the authorized target allow-list is empty, all recon operations (`/recon`, `/dns`, scheduled checks, callbacks) refuse to run and make zero external target requests.
- **Explicit Out-of-Scope Rejection:** Only domains explicitly added via `/scope add <domain>` (and their subdomains) are permitted. Localhost, private/reserved IPs, and non-authorized domains are rejected.
- **Passive-Only from Cloud:** No port scanning, brute-forcing, directory fuzzing, credential stuffing, or exploitation. Queries are strictly passive:
  - Certificate Transparency logs (`crt.sh`)
  - DNS-over-HTTPS posture (`cloudflare-dns.com`: SPF, DMARC, CAA, DNSSEC)
  - Passive HTTP security header grading (`HEAD` on authorized domain)
  - Dependency vulnerability lookup (`api.osv.dev`)
- **Confidentiality & `/forget`:** Findings and target scopes are restricted to authorized admins (`adminOnly` / signed `initData`) and are completely wiped by `/forget`.

## Commands
- `/scope add <domain>` | `/scope list` | `/scope remove <domain>` — Manage authorized target allow-list (admin-only).
- `/recon <domain>` — Run scope-gated passive CT diff, DoH DNS posture, and HTTP header grading (`workers/`).
- `/dns <domain>` — Run scope-gated passive DoH DNS posture check (`tgcloud/`).
- `/osv <ecosystem> <package> <version>` — Query OSV.dev for known advisories (e.g. `/osv npm express 4.17.1`).
- `/roe` — Display Rules of Engagement and boundaries.
- `/privacy` and `/forget` — Inspect and wipe all stored user/target data.
