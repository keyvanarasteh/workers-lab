import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  roe_text:
    '<b>📜 Retest Ledger — Angajman Kuralları (RoE)</b>\n' +
    '• <b>Önce Kapsam (Fail Closed):</b> Yalnızca <code>/scope_add</code> ile eklenen yetkili alan adları kontrol edilir; kapsam boşsa hiçbir hedefe dokunulmaz.\n' +
    '• <b>%100 Pasif Kontrol:</b> Her doğrulama yalnızca tek bir pasif HTTP <code>GET</code> isteği atar (yönlendirme izlenmez). Port taraması, kaba kuvvet veya payload yoktur.\n' +
    '• <b>Gizli Kanıtlar:</b> Tüm bulgular, kapsam listesi ve doğrulama kanıtları yalnızca yöneticilere açıktır.\n' +
    '• <b>Denetim &amp; Silme:</b> Hedefe dokunan her işlem loglanır ve <code>/forget</code> ile temizlenir.',
  scope_empty: 'Yetkili kapsam boş. Eklemek için: <code>/scope_add portal.example.com</code>',
  scope_title: '<b>🎯 Yetkili Test Kapsamı</b>',
  scope_added: 'Kapsama eklendi: <code>{domain}</code>',
  scope_removed: 'Kapsamdan çıkarıldı: <code>{domain}</code>',
  scope_missing: '<code>{domain}</code> kapsam listesinde bulunamadı.',
  scope_usage: 'Kullanım: <code>/scope_add &lt;alan-adı&gt; [not]</code>',
  scope_del_usage: 'Kullanım: <code>/scope_del &lt;alan-adı&gt;</code>',
  finding_usage:
    'Kullanım: <code>/finding_add &lt;low|medium|high|critical&gt; &lt;hsts|csp|xfo|nosniff|cors-strict|cookie-flags|security-txt&gt; &lt;url&gt; &lt;başlık&gt;</code>',
  finding_added:
    '<b>📌 Bulgu #{id} kaydedildi</b> ({severity})\n' +
    'Kontrol: <code>{check}</code> · Durum: <code>open</code>\n' +
    'Hedef: <code>{url}</code>\n' +
    'Başlangıç SHA-256: <code>{hash}</code>',
  findings_empty: 'Kayıtlı sızma testi bulgusu yok.',
  findings_title: '<b>🔐 Gizli Bulgu Kayıtları ({count})</b>',
  retest_usage: 'Kullanım: <code>/retest &lt;bulgu-id&gt;</code>',
  attest_usage: 'Kullanım: <code>/attest &lt;bulgu-id&gt;</code>',
  finding_missing: 'Bulgu #{id} bulunamadı.',
  finding_deleted: 'Bulgu #{id} ve çalıştırma geçmişi silindi.',
};

export const en: Dictionary = {
  roe_text:
    '<b>📜 Retest Ledger — Rules of Engagement (RoE)</b>\n' +
    '• <b>Scope First (Fail Closed):</b> Only authorized domains in <code>/scope_add</code> can be checked; an empty scope refuses every target.\n' +
    '• <b>100% Passive Only:</b> Each retest sends a single passive HTTP <code>GET</code> (no redirect following). Zero port scans, brute force, or payloads.\n' +
    '• <b>Confidential Evidence:</b> Findings, scope lists, and attestations are restricted to admins only.\n' +
    '• <b>Audit &amp; Retention:</b> Every target-touching action is logged and deleted by <code>/forget</code> or 30-day cleanup.',
  scope_empty: 'Engagement scope is empty. Add an authorized domain with <code>/scope_add portal.example.com</code>.',
  scope_title: '<b>🎯 Authorized Engagement Scope</b>',
  scope_added: 'Added to authorized scope: <code>{domain}</code>',
  scope_removed: 'Removed from scope: <code>{domain}</code>',
  scope_missing: '<code>{domain}</code> was not in the scope list.',
  scope_usage: 'Usage: <code>/scope_add &lt;domain&gt; [note]</code>',
  scope_del_usage: 'Usage: <code>/scope_del &lt;domain&gt;</code>',
  finding_usage:
    'Usage: <code>/finding_add &lt;low|medium|high|critical&gt; &lt;hsts|csp|xfo|nosniff|cors-strict|cookie-flags|security-txt&gt; &lt;url&gt; &lt;title&gt;</code>',
  finding_added:
    '<b>📌 Finding #{id} recorded</b> ({severity})\n' +
    'Check: <code>{check}</code> · Status: <code>open</code>\n' +
    'Target: <code>{url}</code>\n' +
    'Baseline SHA-256: <code>{hash}</code>',
  findings_empty: 'No confidential findings recorded yet.',
  findings_title: '<b>🔐 Confidential Findings ({count})</b>',
  retest_usage: 'Usage: <code>/retest &lt;finding-id&gt;</code>',
  attest_usage: 'Usage: <code>/attest &lt;finding-id&gt;</code>',
  finding_missing: 'Finding #{id} was not found.',
  finding_deleted: 'Finding #{id} and its retest history were deleted.',
};
