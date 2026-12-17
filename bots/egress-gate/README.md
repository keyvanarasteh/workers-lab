# Egress Gate (`WRK-30` · BGT207)

Fail-closed serverless **egress firewall** and **DNS exfiltration detector** built on both **Cloudflare Workers** (`@workers-lab/engine`) and **Telegram Serverless** (`tgcloud`).

- **Vision Issue:** https://github.com/keyvanarasteh/workers-lab/issues/96
- **Course:** BGT207 — Güvenlik Duvarı Çözümleri (*Görünmeyen Duvarlar*)

---

## Problem & Users

Inbound firewalls and WAFs protect public entry points, but outbound (**egress**) requests from workers, webhooks, and microservices are often left unrestricted — creating blind spots for **SSRF**, **DNS rebinding**, **punycode/IDN homographs**, and **high-entropy DNS tunneling / data exfiltration**.

**Egress Gate** gives security engineers and lab operators:
1. **Fail-closed egress allow-list** (`/allow add|list|remove`) supporting exact domains and `*.example.com` wildcards, with permanent block precedence and TTL temporary allows.
2. **Deep target inspection** (`/check <target> [client_id]` and `POST /m/egress-gate/egress/check`):
   - `isPublicTarget` SSRF guard (`localhost`, `.internal`, `.local`, RFC1918/CGNAT/loopback/link-local)
   - Raw IPv4/IPv6 literal blocking
   - Punycode (`xn--`) and non-ASCII homograph blocking
   - Passive **DNS-over-HTTPS (DoH)** `A`-record resolution with **DNS rebinding** detection
   - **Shannon entropy** & subdomain structure scoring (`exfil_score` 0–100) to detect DNS tunneling
3. **Weighted cost quota & auto-quarantine (zero per-request KV writes):**
   - Uses D1 `counters` (`tgcloud`: `cache.incr`) in 15-minute windows (`budget = 25`): exact allow = `1`, wildcard = `3`, un-allowlisted = `5`, policy block = `8`, SSRF/tunnel/rebinding = `10`.
   - Exceeding the budget or triggering DNS tunneling/rebinding automatically quarantines the client (`/quarantine list|release`) and enqueues a Telegram alert via **Queues**.
4. **One-tap Telegram remediation & Mini App:**
   - Admin inline buttons on every alert: `⏱ Temp Allow 1h`, `🚫 Permanent Block`, `🔒 Quarantine Client`.
   - Daily `08:00 UTC` **Cron** digest summarizing 24h checks, top blocked hosts, peak exfil score, and active quarantines.
   - Interactive `tgcloud` **Mini App** displaying live KPIs, recent decisions, entropy scores, quarantined clients, and an on-demand target evaluator.

---

## Architecture

```mermaid
flowchart LR
  User["Admin / Operator (Telegram & Mini App)"] --> TG["Telegram Bot API"]
  Svc["Worker / Service Caller"] -->|"POST /m/egress-gate/egress/check\n(Bearer EGRESS_API_TOKEN)"| Edge["Cloudflare Worker (@workers-lab/engine)"]
  TG -->|"Webhook + Secret"| Edge
  Edge -->|"SSRF / Punycode / Entropy / DoH"| Policy["Egress Policy Engine"]
  Policy -->|"Passive DNS-over-HTTPS"| DoH["Cloudflare DoH (1.1.1.1)"]
  Edge -->|"Rules, Decisions, Quarantine, Weighted Counters"| D1["Cloudflare D1"]
  Edge -->|"Admin snapshot only (never per-request)"| KV["Cloudflare KV"]
  Edge -->|"Block / Quarantine Events"| Q["Cloudflare Queues"]
  Q -->|"Batch Alert + Inline Buttons"| TG
  Cron["Cron (08:00 UTC Digest / 03:00 UTC Cleanup)"] --> Edge
  TG -->|"Telegram Serverless Twin"| TGC["tgcloud (schema.js + cache.incr + tasks + Mini App)"]
```

---

## Commands & Endpoints

| Surface | Access | Description |
|---|---|---|
| `/check <target> [client_id]` | Any user | Evaluate a URL/domain for SSRF, IP-literal, punycode, DoH rebinding, Shannon entropy, and allow-list policy |
| `/allow list` | Any user | List active allow/block egress rules and TTLs |
| `/allow add\|remove <domain>` | Admin only | Add or remove an exact or `*.domain` rule |
| `/quarantine list` | Any user | List currently quarantined clients |
| `/quarantine release <client_id>` | Admin only | Release a client from quarantine |
| `/alerts on\|off` | Admin only | Subscribe/unsubscribe the chat to Queue alerts and daily Cron digests |
| `/privacy`, `/forget` | Any user | Engine privacy notice and full deletion of user decisions, alerts, and user quarantine |
| `POST /m/egress-gate/egress/check` | Bearer token | Fail-closed HTTP egress decision API (`503` if token unset, `401` if invalid, `200` allow, `403` block) |
| Mini App (`dashboard`, `check`) | Telegram `initData` | Live KPI cards, decision/entropy log, quarantined clients, active rules, and live target evaluator |

---

## Data Stored & Privacy

- `egress_rules` — admin-managed allow/block domain patterns and optional expiry (`expires_at`).
- `egress_quarantine` — active quarantined `client_id` records with reason, score, and 1-hour TTL (user's `tg:<id>` record removed by `/forget`).
- `egress_decisions` — 14-day egress audit log (`id`, `user_id`, `client_id`, `target`, `host`, `verdict`, `reason`, `entropy`, `exfil_score`, `cost`, `dns_ips`, `created_at`); pruned nightly and cleared per user by `/forget`.
- `egress_alerts` — admin `chat_id` subscriptions; cleared by `/forget`.
- `counters` (Workers D1) / `cache.incr` (`tgcloud`) — ephemeral 15-minute weighted cost buckets.

---

## Threat Model & Security Controls

1. **Fail-closed everywhere:** Empty allow-list blocks all egress; missing `EGRESS_API_TOKEN`/`ADMIN_TOKEN` returns `503`; invalid Bearer token returns `401` (constant-time `safeEqual`).
2. **SSRF & DNS Rebinding defense:** Rejects private/loopback/link-local targets (`isPublicTarget`), raw IP literals, punycode (`xn--`), and public domains whose DoH `A` records resolve to `PRIVATE_CIDRS`.
3. **No secrets in repo:** All tokens live in `.dev.vars` / `wrangler secret put` / `.tgcloud` (git-ignored).
4. **Admin isolation:** Rule mutations, quarantine release, alert subscriptions, and inline remediation callbacks enforce `adminOnly()` / `requireAdmin()`.
5. **XSS-safe output:** All Telegram HTML replies use `escapeHtml()`; the Mini App uses strict CSP (`default-src 'self'`) and renders all untrusted fields with `textContent`.
6. **Cloudflare free-quota protection:** Zero per-request KV writes; weighted quotas run atomically in D1 `counters` (Workers) and `cache.incr` (`tgcloud`), and optional KV snapshot writes catch quota exceptions.

---

## Run, Test & Deploy

### Local checks & unit tests
```bash
npm run check
npx wrangler deploy --dry-run -c bots/egress-gate/workers/wrangler.jsonc
```

### Cloudflare Workers
```bash
cp bots/egress-gate/workers/.dev.vars.example bots/egress-gate/workers/.dev.vars
# Create D1, KV, Queue and fill wrangler.jsonc locally (do not commit real IDs)
npx wrangler d1 migrations apply REPLACE_WITH_D1_NAME --remote -c bots/egress-gate/workers/wrangler.jsonc
npx wrangler deploy -c bots/egress-gate/workers/wrangler.jsonc
```

### Telegram Serverless (`tgcloud`)
Use a **second, separate** BotFather token for `tgcloud`:
```bash
cd bots/egress-gate/tgcloud
npx tgcloud push
npx tgcloud status
```

---

## Known Limits

- DoH resolution checks IPv4 `A` records via Cloudflare DoH (`1.1.1.1`) passively without following HTTP redirects to target origins.
- Weighted cost windows are fixed 15-minute buckets (`900s`); very slow low-volume exfiltration below entropy/length thresholds requires complementary network-layer logging.
