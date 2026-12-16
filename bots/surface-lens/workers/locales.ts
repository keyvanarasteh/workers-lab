import type { Dictionary } from '@workers-lab/engine';

export const en: Dictionary = {
  scope_usage: 'Usage: /scope add <domain|*.domain|lab:name> | /scope list | /scope remove <entry>',
  scope_empty: 'Scope allow-list is EMPTY (fail-closed). Zero target operations are permitted until an authorized entry is added via <code>/scope add</code>.',
  scope_added: 'Authorized scope entry added: <code>{entry}</code> ({kind}).',
  scope_removed: 'Removed scope entry: <code>{entry}</code>.',
  inspect_usage: 'Usage: /inspect <https://in-scope-host/...>',
  report_usage: 'Usage: /report <in-scope-host>',
  findings_empty: 'No confidential findings recorded yet.',
  auditlog_empty: 'No target actions recorded yet.',
};

export const tr: Dictionary = {
  scope_usage: 'Kullanım: /scope add <domain|*.domain|lab:ad> | /scope list | /scope remove <girdi>',
  scope_empty: 'Kapsam izin listesi BOŞ (fail-closed). <code>/scope add</code> ile yetkili hedef eklenene kadar hiçbir işlem çalışmaz.',
  scope_added: 'Yetkili kapsam girdisi eklendi: <code>{entry}</code> ({kind}).',
  scope_removed: 'Kapsam girdisi kaldırıldı: <code>{entry}</code>.',
  inspect_usage: 'Kullanım: /inspect <https://kapsam-ici-hedef/...>',
  report_usage: 'Kullanım: /report <kapsam-ici-hedef>',
  findings_empty: 'Henüz gizli bulgu kaydedilmedi.',
  auditlog_empty: 'Henüz denetim kaydı yok.',
};
