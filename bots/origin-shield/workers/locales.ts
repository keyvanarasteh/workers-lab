import type { Dictionary } from '@workers-lab/engine';

export const en: Dictionary = {
  allow_usage: 'Usage: /allow add <domain> | /allow list | /allow remove <domain>',
  allow_added: 'Added <code>{domain}</code> to the authorized Origin Shield allow-list.',
  allow_removed: 'Removed <code>{domain}</code> from the allow-list.',
  allow_empty: 'Allow-list is empty (fail-closed). Add an authorized domain with <code>/allow add example.com</code>.',
  allow_title: '<b>Authorized Origin Shield Domains</b>',
  not_in_allowlist: 'Refused (fail-closed): <code>{domain}</code> is not in the authorized allow-list. Add it with /allow add first.',
  audit_usage: 'Usage: /audit <allow-listed-domain>',
  genfw_usage: 'Usage: /genfw <ufw|nftables|nginx> <allow-listed-domain>',
  lintfw_usage: 'Usage: /lintfw <paste UFW, nftables, or Nginx rules>',
  report_usage: 'Usage: /report <allow-listed-domain>',
  no_audit_yet: 'No audit stored yet for <code>{domain}</code>. Run <code>/audit {domain}</code> first.',
  muted_ok: 'Muted drift alerts for <code>{domain}</code> for 24 hours.',
  ack_ok: 'Acknowledged latest posture findings for <code>{domain}</code>.',
};

export const tr: Dictionary = {
  allow_usage: 'Kullanım: /allow add <domain> | /allow list | /allow remove <domain>',
  allow_added: '<code>{domain}</code> yetkili Origin Shield izin listesine eklendi.',
  allow_removed: '<code>{domain}</code> izin listesinden çıkarıldı.',
  allow_empty: 'İzin listesi boş (fail-closed). Önce <code>/allow add example.com</code> ile yetkili alan adı ekleyin.',
  allow_title: '<b>Yetkili Origin Shield Alan Adları</b>',
  not_in_allowlist: 'Reddedildi (fail-closed): <code>{domain}</code> yetkili izin listesinde değil. Önce /allow add ile ekleyin.',
  audit_usage: 'Kullanım: /audit <izinli-domain>',
  genfw_usage: 'Kullanım: /genfw <ufw|nftables|nginx> <izinli-domain>',
  lintfw_usage: 'Kullanım: /lintfw <UFW, nftables veya Nginx kurallarını yapıştırın>',
  report_usage: 'Kullanım: /report <izinli-domain>',
  no_audit_yet: '<code>{domain}</code> için henüz denetim yok. Önce <code>/audit {domain}</code> çalıştırın.',
  muted_ok: '<code>{domain}</code> için sapma uyarıları 24 saat susturuldu.',
  ack_ok: '<code>{domain}</code> için son bulgular onaylandı.',
};
