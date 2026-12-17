import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  roe_title: '<b>API Spec Auditor — Angajman Kuralları (RoE)</b>',
  roe_body:
    '1. <b>Önce Kapsam (Fail-Closed):</b> İzin listesi boşsa veya hedef kapsam dışındaysa hiçbir uzak spec isteği yapılmaz.\n' +
    '2. <b>%100 Pasif Denetim:</b> Port tarama, kaba kuvvet, fuzzing veya istismar yoktur; yalnızca izinli spec URL\'sine tekil pasif GET (yönlendirme kapalı, 6 sn, ≤512 KB) veya çevrimdışı OpenAPI/GraphQL metin analizi yapılır.\n' +
    '3. <b>Gizli Bulgular:</b> Kapsam, bulgu, diff ve denetim kayıtları yalnızca yetkili yöneticilere (<code>ADMIN_CHAT_IDS</code>) açıktır.\n' +
    '4. <b>Tam Temizlik:</b> <code>/forget</code> tüm verilerinizi siler; 30 günden eski kayıtlar zamanlanmış görevle temizlenir.\n' +
    '5. <b>Denetim Kaydı & Hız Sınırı:</b> Her işlem <code>asa_audit_log</code> tablosuna kaydedilir.',
  scope_added: 'Kapsama eklendi: <code>{pattern}</code>',
  scope_removed: 'Kapsamdan silindi: <code>{pattern}</code>',
  scope_empty: 'Kapsam izin listesi <b>boş</b> (fail-closed). Yetkili bir alan adı ekleyin: <code>/scope_add api.example.com</code>',
  scope_list_title: '<b>Yetkili Kapsam İzin Listesi</b>',
  scope_refused: '<b>Kapsam reddedildi (fail-closed):</b> {reason}',
  spec_added: 'Spec kaydedildi: <b>{name}</b> → <code>{url}</code>\nDenetlemek için: <code>/audit {name}</code>',
  spec_removed: 'Spec silindi: <b>{name}</b>',
  spec_empty: 'Henüz kayıtlı spec yok. Önce kapsam ekleyin (<code>/scope_add</code>), sonra <code>/spec_add &lt;ad&gt; &lt;url&gt;</code>.',
  spec_list_title: '<b>Kayıtlı API Spec Hedefleri</b>',
  audit_usage:
    'Kullanım:\n• Kayıtlı spec için: <code>/audit &lt;spec-adi&gt;</code>\n• Çevrimdışı pasif analiz için: <code>/audit {"openapi":"3.0.0",...}</code> veya GraphQL SDL yapıştırın.',
  audit_done:
    '<b>Pasif API Denetimi Tamamlandı — {name}</b>\n' +
    'Tür: <code>{kind}</code> · Uç Nokta: <b>{endpoints}</b> · SHA-256: <code>{hash}</code>\n' +
    'Bulgular: 🔴 Kritik: <b>{critical}</b> · 🟠 Yüksek: <b>{high}</b> · 🟡 Orta: <b>{medium}</b> · 🔵 Düşük: <b>{low}</b>',
  findings_empty: 'Kayıtlı bulgu yok. <code>/audit</code> ile pasif analiz çalıştırın.',
  findings_title: '<b>Gizli OWASP API Top 10 Bulguları</b>',
  finding_updated: 'Bulgu #{id} güncellendi → <b>{status}</b>',
  finding_deleted: 'Bulgu #{id} silindi.',
  finding_not_found: 'Bulgu bulunamadı.',
  diff_need_two: '<b>{name}</b> için karşılaştırma yapmak üzere en az 2 snapshot gerekiyor. Bir kez daha <code>/audit {name}</code> çalıştırın.',
  diff_title: '<b>Spec Drift Karşılaştırması — {name}</b>',
  report_empty: '<b>{name}</b> için henüz denetim kaydı yok.',
  auditlog_empty: 'Henüz denetim kaydı yok.',
  auditlog_title: '<b>Son Denetim Kayıtları (Audit Log)</b>',
  studio_open: '<b>API Spec Auditor Studio</b>\nPasif OpenAPI/GraphQL analizini, kapsam yönetimini, drift farklarını ve Markdown raporu Mini App üzerinden yönetin.',
};

export const en: Dictionary = {
  roe_title: '<b>API Spec Auditor — Rules of Engagement (RoE)</b>',
  roe_body:
    '1. <b>Scope First (Fail-Closed):</b> If the allow-list is empty or a host is out of scope, zero remote spec requests execute.\n' +
    '2. <b>100% Passive Auditing:</b> No port scanning, brute-forcing, fuzzing, or exploitation — only a single passive GET (manual redirect, 6s, ≤512 KB) to allow-listed spec URLs or offline OpenAPI/GraphQL text analysis.\n' +
    '3. <b>Confidential Findings:</b> Scopes, findings, diffs, and audit logs are strictly gated to authorized admins (<code>ADMIN_CHAT_IDS</code>).\n' +
    '4. <b>Full Wipe:</b> <code>/forget</code> deletes all stored data; records older than 30 days are purged by scheduled cleanup.\n' +
    '5. <b>Audit Log & Rate Limit:</b> Every action is logged in <code>asa_audit_log</code> and rate-limited.',
  scope_added: 'Added to scope allow-list: <code>{pattern}</code>',
  scope_removed: 'Removed from scope allow-list: <code>{pattern}</code>',
  scope_empty: 'Scope allow-list is <b>empty</b> (fail-closed). Add an authorized domain: <code>/scope_add api.example.com</code>',
  scope_list_title: '<b>Authorized Scope Allow-List</b>',
  scope_refused: '<b>Scope refused (fail-closed):</b> {reason}',
  spec_added: 'Spec registered: <b>{name}</b> → <code>{url}</code>\nRun audit: <code>/audit {name}</code>',
  spec_removed: 'Spec removed: <b>{name}</b>',
  spec_empty: 'No registered specs yet. Add a scope (<code>/scope_add</code>), then <code>/spec_add &lt;name&gt; &lt;url&gt;</code>.',
  spec_list_title: '<b>Registered API Spec Targets</b>',
  audit_usage:
    'Usage:\n• Registered spec: <code>/audit &lt;spec-name&gt;</code>\n• Offline passive audit: <code>/audit {"openapi":"3.0.0",...}</code> or paste GraphQL SDL.',
  audit_done:
    '<b>Passive API Audit Complete — {name}</b>\n' +
    'Kind: <code>{kind}</code> · Endpoints: <b>{endpoints}</b> · SHA-256: <code>{hash}</code>\n' +
    'Findings: 🔴 Critical: <b>{critical}</b> · 🟠 High: <b>{high}</b> · 🟡 Medium: <b>{medium}</b> · 🔵 Low: <b>{low}</b>',
  findings_empty: 'No findings recorded. Run <code>/audit</code> to perform a passive analysis.',
  findings_title: '<b>Confidential OWASP API Top 10 Findings</b>',
  finding_updated: 'Finding #{id} updated → <b>{status}</b>',
  finding_deleted: 'Finding #{id} deleted.',
  finding_not_found: 'Finding not found.',
  diff_need_two: 'At least 2 snapshots are needed to diff <b>{name}</b>. Run <code>/audit {name}</code> again after a spec update.',
  diff_title: '<b>Spec Drift Diff — {name}</b>',
  report_empty: 'No audit data found for <b>{name}</b>.',
  auditlog_empty: 'No audit log entries yet.',
  auditlog_title: '<b>Recent Audit Log</b>',
  studio_open: '<b>API Spec Auditor Studio</b>\nRun passive OpenAPI/GraphQL audits, manage scope, inspect drift diffs, and export sanitized Markdown reports in the Mini App.',
};
