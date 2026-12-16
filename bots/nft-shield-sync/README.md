# NFT Shield Sync (WRK-30)

- **Course:** BGT207
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

Linux ag gecitlerinde (`nftables` / IDS) tespit edilen saldirgan IP adreslerinin dinamik olarak engellenmesi, TTL suresi dolan kurallarin temizlenmesi ve Telegram uzerinden kural senkronizasyonu.

## Architecture

```mermaid
flowchart LR
  IDS[Linux Gateway / nftables] -->|POST /m/nft-shield-sync/ingest| W[Cloudflare Worker]
  W --> D1[(D1: fw_blocked_ips & fw_audit_logs)]
  W --> KV[(KV: fw:blocklist)]
  W <--> TG[Telegram Admin]
  TGC[tgcloud Serverless] <--> TG
```

## Data Stored

- **`fw_blocked_ips` (D1):** `owner_id`, `ip`, `reason`, `source`, `expires_at`, `created_at`
- **`fw_audit_logs` (D1):** `owner_id`, `action`, `ip`, `detail`, `created_at`
- **`fw:blocklist:<user_id>` (KV):** Aktif blok listesi ozeti (1 saat TTL)
- **`/forget` Garantisi:** Kullanici `/forget` onayladiginda tum blok kurallari, denetim kayitlari ve onbellek silinir.

## Threat Model

- **Admin Allow-List:** Yalnizca `ADMIN_CHAT_IDS` / `admin:ids` listesindeki yoneticiler islem yapabilir (fail-closed).
- **Webhook Dogrulamasi:** `/ingest` ve `/feed` uc noktalari `X-Webhook-Secret` basligini `safeEqual` ile dogrular.
- **Ozel Ag Korumasi:** `PRIVATE_CIDRS` kontrolu ile yerel/ozel IP araliklarinin engellenmesi reddedilir.

## Run & Deploy

```bash
cd bots/nft-shield-sync/workers && cp .dev.vars.example .dev.vars && npm run db:migrate:local && npm run dev
cd bots/nft-shield-sync/tgcloud && npx tgcloud login && npx tgcloud push && npx tgcloud migrate
```

## Limits

- KV ucretsiz yazma kotasina karsi onbellek guncellemeleri `try/catch` ile korunur; D1 yazmalari kesintisiz calisir.
