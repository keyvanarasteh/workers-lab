import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  lint_header: '<b>Güvenlik Duvarı Kural Denetimi</b> ({engine} · {count} kural)',
  lint_score: 'Risk Skoru: <b>{score}/100</b> [{severity}]',
  lint_clean: 'Kritik açık bulunmadı. Varsayılan engelleme ve port kısıtları uyumlu.',
  profiles_title: '<b>Sıkılaştırılmış Güvenlik Duvarı Şablonları</b> — bir profil seç:',
  finder_title: '<b>Kurumsal Güvenlik Duvarı Ürün Bulucu</b>',
  history_empty: 'Kayıtlı kural denetim geçmişin yok. Örnek: <code>/lint ufw allow 22/tcp</code>',
  history_title: '<b>Son Kural Denetimlerin</b>',
  sub_ok: 'Bu sohbet güvenlik duvarı uyarı yayınlarına abone edildi.',
  unsub_ok: 'Bu sohbet uyarı yayınlarından çıkarıldı.',
  bcast_empty: 'Yayın mesajı boş olamaz. Örnek: <code>/advisory Acil SSH port kısıtlaması</code>',
  bcast_queued: 'Yayın kuyruğa eklendi (25 sohbetlik paketler hâlinde gönderilecek).',
};

export const en: Dictionary = {
  lint_header: '<b>Firewall Policy Audit</b> ({engine} · {count} rule(s))',
  lint_score: 'Risk Score: <b>{score}/100</b> [{severity}]',
  lint_clean: 'No critical exposures detected. Default-deny and port restrictions look solid.',
  profiles_title: '<b>Hardened Firewall Baseline Profiles</b> — select a template:',
  finder_title: '<b>Enterprise Firewall Product Finder</b>',
  history_empty: 'No stored policy audits yet. Try: <code>/lint ufw allow 22/tcp</code>',
  history_title: '<b>Your Recent Policy Audits</b>',
  sub_ok: 'This chat is now subscribed to firewall security broadcasts.',
  unsub_ok: 'This chat has been unsubscribed from firewall security broadcasts.',
  bcast_empty: 'Broadcast text cannot be empty. Example: <code>/advisory Restrict SSH to VPN CIDR</code>',
  bcast_queued: 'Broadcast queued (dispatched in batches of 25 chats).',
};
