# Uptime Incident Sentinel (`WRK-04`)

Uptime, Incident Lifecycle & On-Call Rotation Platform for **BGT207**.

## Problem ve Amaç
İzin verilen hedeflerin erişilebilirliğini izlemek, kesinti olaylarını (`/incident`, `/ack`, `/resolve`) kayıt altına almak ve nöbetçi (on-call) atamalarını yönetmek.

## Kullanıcılar ve Yetkiler
- **Yöneticiler (`ADMIN_IDS`):** `/incident`, `/ack` ve `/resolve` yönetim komutlarını kullanabilir.
- **Standart Kullanıcılar:** Durum sorgulama ve `/privacy`, `/forget` komutlarını kullanabilir; yetkisiz yönetim komutları reddedilir.

## Mimari Diyagram
```mermaid
flowchart LR
    TG[Telegram Webhook] --> W[Cloudflare Worker]
    CR[Cron / Scheduled] --> W
    W --> D1[(Cloudflare D1)]
    W --> TGC[tgcloud Serverless]
