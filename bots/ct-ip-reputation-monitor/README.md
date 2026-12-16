# Attack Surface CT Subdomain & IP Reputation Monitor (`WRK-05` — BGT207)

> **Author:** Mevlit Kaan Öztürk (`@kkaanozturk`)  
> **Course:** BGT207 — Güvenlik Duvarı Çözümleri (Firewall Solutions)  
> **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem & Vision

Shadow subdomains and newly issued TLS certificates often expose forgotten staging panels before defenders update their firewall or Zero Trust rules. Meanwhile, SOC/firewall operators frequently need quick, quota-safe public IPv4/IPv6 reputation checks without risking SSRF against internal RFC1918 networks.

`ct-ip-reputation-monitor` polls public Certificate Transparency logs (`crt.sh`) on a 12-hour schedule strictly for admin allow-listed root domains, diffs newly discovered subdomains in D1, alerts via Queues with inline Acknowledge/Flag triage buttons, and offers daily quota-enforced public IPv4/IPv6 RDAP reputation lookups on both **Cloudflare Workers** and **Telegram Serverless (`tgcloud`)**.

## Architecture

```mermaid
flowchart LR
  Admin["Firewall Admin (Telegram)"] -->|"Commands / Callbacks"| WBot["Cloudflare Worker (@workers-lab/engine)"]
  Cron["Cron (0 */12 * * *)"] -->|"Poll allow-listed domains"| WBot
  WBot -->|"Passive HTTPS GET"| CRT["crt.sh Public CT Logs"]
  WBot -->|"Public IPv4/IPv6 only"| RDAP["rdap.org Public RDAP"]
  WBot -->|"Domains, Subdomains, Quotas, Lookups"| D1["Cloudflare D1"]
  WBot -->|"6h IP report cache"| KV["Cloudflare KV"]
  WBot -->|"New subdomain alerts (max_retries: 5)"| Q["Cloudflare Queues"]
  Q --> Admin

  Admin -->|"Commands / Mini App"| TG["Telegram Serverless (tgcloud)"]
  TG -->|"SQLite schema.js + durable quota counter"| TDB["tgcloud DB & Cache"]
  TG -->|"pollCt + notifySubdomains + cleanup"| TQ["tgcloud Tasks & Cron"]
  TG -->|"summary endpoint"| MA["Telegram Mini App"]
```

## Commands

| Command | Access | Description |
|---|---|---|
| `/domain add <root-domain>` | Admin | Add a root domain to the CT monitoring allow-list |
| `/domain del <root-domain>` | Admin | Remove a root domain from monitoring |
| `/domain list` | Admin | List allow-listed root domains |
| `/scan [root-domain]` | Admin | Trigger an immediate CT poll for an allow-listed domain |
| `/subdomains [root-domain]` | User | List discovered subdomains with Ack / Flag inline buttons |
| `/ip <ipv4\|ipv6>` | User | Quota-enforced (20/day) public IPv4/IPv6 RDAP reputation lookup |
| `/quota` | User | View remaining daily IP lookup quota |
| `/privacy`, `/forget`, `/help` | Built-in | Privacy notice, full data wipe, and help |

## Security & Free-Quota Guarantees

1. **Fail-Closed Allow-List:** If `ct_domains` is empty, scheduled polling does nothing and `/scan` refuses. Non-allow-listed domains are rejected.
2. **No Private Targets (SSRF Defense):** `/ip` validates every IPv4/IPv6 address and rejects all RFC1918, loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), and multicast/reserved ranges before making any outbound `fetch()`.
3. **Serverless-First Quota Protection:**
   - Daily per-user IP lookup counters live in **D1** (`ct_ip_quotas`) on Workers and durable SQLite counters on `tgcloud` — **zero** per-request writes to Cloudflare KV.
   - Public IP reports are cached in KV for 6 hours with `tryPutCache` (catching refused writes gracefully).
   - Cron runs every 12 hours (`0 */12 * * *`), never on short intervals.
4. **Data Minimization & `/forget`:** Only allow-listed domains, discovered subdomains, daily quota counters, and 7-day lookup summaries are stored. `/forget` deletes all rows for the user immediately.

## Threat Model

| Threat | Mitigation |
|---|---|
| SSRF / internal network probing via `/ip` | `validatePublicIp()` rejects all `PRIVATE_CIDRS` and local domains fail-closed |
| Abuse of outbound RDAP API calls | Per-user daily quota (`DAILY_IP_QUOTA = 20`) + 6-hour response cache |
| Unauthorized modification of monitored domains | `ownerOnly()` (Workers) and `requireAdmin()` (`tgcloud` & Mini App) |
| HTML injection from untrusted CT issuer/subdomain or RDAP org fields | All external values escaped via `escapeHtml()` before Telegram HTML output |

## Running & Deploying

### Cloudflare Workers
```bash
npm install --no-package-lock
npm run check

# Configure D1, KV, Queue IDs in bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
npx wrangler d1 migrations apply <D1_NAME> --remote -c bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
npx wrangler secret put TELEGRAM_BOT_TOKEN -c bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET -c bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
npx wrangler secret put ADMIN_TOKEN -c bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
npx wrangler deploy -c bots/ct-ip-reputation-monitor/workers/wrangler.jsonc
# Set PUBLIC_URL and ADMIN_CHAT_IDS in wrangler.jsonc, then register Telegram's webhook:
curl -X POST "$PUBLIC_URL/admin/tg/setup" -H "Authorization: Bearer $ADMIN_TOKEN"
```

### Telegram Serverless (`tgcloud`)
```bash
cd bots/ct-ip-reputation-monitor/tgcloud
npx tgcloud login
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

Or run locally while on the waitlist:
```bash
npm run dev:tgcloud -- ct-ip-reputation-monitor
```

## Proof Video

- **Demo & Proof Video (Drive):** https://drive.google.com/file/d/15kqKXQqFfH1DQ9js0K6vcUs0MR9v_bA_/view?usp=sharing

