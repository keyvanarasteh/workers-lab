# WRK-03 — Domain Posture, TLS Expiry & DNS Change Suite (BGT207)

Full domain posture monitor for an admin-managed allow-list, implemented on **Cloudflare Workers** (`workers/`) and **Telegram Serverless** (`tgcloud/`).

## Features
- **Admin Allow-List (`/allow add|list|remove`):** Fail-closed domain allow-list stored in D1. Empty allow-list refuses all checks.
- **DoH DNS Record Diffing (`/dnsdiff <domain>`):** Queries `A`, `AAAA`, `MX`, `TXT`, and `NS` via Cloudflare DoH and compares against the previous KV snapshot to highlight added/removed records.
- **TLS Expiry & HTTP Security Header Grading (`/posture <domain>`):** Checks certificate expiry (`not_after` via CT logs) and grades `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy` (A–F), recording results in D1.
- **History & Forget (`/history`, `/forget`):** Displays recent D1 posture checks and wipes all stored user/domain data on `/forget`.
