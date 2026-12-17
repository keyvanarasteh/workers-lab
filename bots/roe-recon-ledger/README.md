# RoE Recon Ledger (`WPT-20`)

- **Course:** MYO062 (İleri Sızma Testi)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)

## Problem

Bulut uzerinden aktif port/zafiyet taramasi yapmadan, yalnizca D1 uzerindeki yetkili Rules of Engagement (RoE) kapsaminda yer alan alan adlari icin pasif Certificate Transparency (crt.sh) kesfi ve yerel laboratuvar bulgu kaydi tutmak.

## Architecture

```mermaid
flowchart LR
  LAB[Local Kali Pentest Lab] -->|POST /m/roe-recon-ledger/ingest| W[Cloudflare Worker]
  W --> D1[(D1: roe_scopes & roe_findings)]
  W --> KV[(KV: roe:ct cache)]
  W <--> TG[Telegram Pentester]
  TGC[tgcloud Serverless] <--> TG
```

## Data Stored

- **`roe_scopes` (D1):** `owner_id`, `domain`, `note`, `created_at`
- **`roe_findings` (D1):** `owner_id`, `domain`, `severity`, `title`, `source`, `created_at`
- **`roe:ct:<user_id>:<domain>` (KV):** Pasif crt.sh alt alan listesi onbellegi (1 saat TTL)
- **`/forget` Garantisi:** Kullanici `/forget` onayladiginda ilgili kullaniciya ait tum kapsam kayitlari ve bulgu defteri silinir.

## Threat Model

- **Fail-Closed RoE Kapsam Kontrolu:** Kapsam listesinde olmayan hicbir alan adi icin pasif kesif veya bulgu kaydi yapilmaz.
- **Aktif Tarama Yasagi:** Bulut Worker yalnizca pasif CT loglarini sorgular; hedef sunuculara aktif HTTP/port tarama istegi gondermez.
- **Admin & Webhook Dogrulamasi:** `ADMIN_CHAT_IDS` ve `safeEqual` webhook kontrolu uygulanir.

## Run & Deploy

```bash
cd bots/roe-recon-ledger/workers && cp .dev.vars.example .dev.vars && npm run db:migrate:local && npm run dev
cd bots/roe-recon-ledger/tgcloud && npx tgcloud login && npx tgcloud push && npx tgcloud migrate
```

## Limits

- crt.sh pasif sorgulari 250 kayit / 25 alt alan ile sinirlandirilmis ve KV uzerinde 1 saat onbelleklenmistir.
