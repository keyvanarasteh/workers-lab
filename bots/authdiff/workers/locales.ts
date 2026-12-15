export const tr: Record<string, string> = {
  roe:
    '<b>AuthDiff — Angajman Kuralları</b>\n' +
    '• Kapsam: yalnızca /scope listesindeki, sahibi olduğunuz os-lab hedefleri.\n' +
    '• Bot hiçbir hedefe istek atmaz; aktif test yalnızca yerel lab ajanıyla, sizin VM\'inizde yapılır.\n' +
    '• Bota sadece özet gelir (durum, uzunluk, anahtar adları, SHA-256); gövde, değer, token gelmez.\n' +
    '• Bulguları yalnızca yöneticiler görür; /forget her şeyi siler, kayıtlar 30 günde silinir.',
  scope_usage: 'Kullanım: <code>/scope add host[:port]</code> · <code>/scope list</code> · <code>/scope remove host[:port]</code>',
  scope_bad: 'Geçersiz kapsam girdisi. Örnek: <code>192.168.56.10:3000</code>, <code>juice.lab.local</code>, <code>*.lab.local</code>',
  scope_added: 'Kapsama eklendi: <code>{host}</code>',
  scope_removed: 'Kapsamdan çıkarıldı: <code>{host}</code>',
  scope_missing: 'Kapsamda yok: <code>{host}</code>',
  scope_empty: 'Kapsam BOŞ: her analiz reddedilir (fail-closed).',
  scope_list: '<b>Kapsam</b>\n{items}',
  runs_empty: 'Henüz çalıştırma yok. Yerel ajanı <code>--send</code> ile çalıştırın.',
  runs_title: '<b>Son çalıştırmalar</b>',
  run_missing: 'Çalıştırma bulunamadı.',
  finding_missing: 'Bulgu bulunamadı.',
  usage_matrix: 'Kullanım: <code>/matrix &lt;run_id&gt;</code>',
  usage_finding: 'Kullanım: <code>/finding &lt;id&gt;</code>',
  logs_empty: 'Kayıt defteri boş.',
  logs_title: '<b>Kayıt defteri</b> (son 15)',
  triage_saved: 'Kaydedildi: {state}',
  run_deleted: 'Çalıştırma silindi.',
  confirm_delete: 'Bu çalıştırma ve bulguları silinsin mi?',
  btn_open: '🗺 Isı haritası',
  btn_critical: '🔥 Kritikler',
  btn_delete: '🗑 Sil',
  btn_yes_delete: 'Evet, sil',
  btn_confirm: '✅ Onayla',
  btn_fp: '🚫 Yanlış alarm',
  btn_public: '🌐 Herkese açık',
  no_critical: 'Bu çalıştırmada yüksek önemli bulgu yok.',
  more_critical: '… ve {n} yüksek bulgu daha: <code>/matrix {run}</code>',
  private_only: 'AuthDiff bulguları gizlidir: bu komutu botla özel sohbette kullanın.',
  agentkey: '<b>Yerel ajan imza anahtarı</b> (yalnızca sizin için)\n<code>{key}</code>\n\nAjanın <code>.env</code> dosyasına <code>AUTHDIFF_AGENT_KEY</code> olarak, <code>AUTHDIFF_ADMIN_ID={id}</code> ile birlikte yazın, sonra bu mesajı silin.',
  agentkey_closed: 'AUTHDIFF_AGENT_KEY secret ayarlı değil: imzalı giriş kapalı.',
};

export const en: Record<string, string> = {
  roe:
    '<b>AuthDiff — Rules of Engagement</b>\n' +
    '• Scope: only os-lab targets you own, listed with /scope.\n' +
    '• The bot never sends a request to a target; active testing runs only through the local agent in your own VM.\n' +
    '• The bot receives summaries only (status, length, key names, SHA-256); never bodies, values or tokens.\n' +
    '• Findings are visible to admins only; /forget deletes everything, records expire after 30 days.',
  scope_usage: 'Usage: <code>/scope add host[:port]</code> · <code>/scope list</code> · <code>/scope remove host[:port]</code>',
  scope_bad: 'Invalid scope entry. Examples: <code>192.168.56.10:3000</code>, <code>juice.lab.local</code>, <code>*.lab.local</code>',
  scope_added: 'Added to scope: <code>{host}</code>',
  scope_removed: 'Removed from scope: <code>{host}</code>',
  scope_missing: 'Not in scope: <code>{host}</code>',
  scope_empty: 'Scope is EMPTY: every analysis is refused (fail-closed).',
  scope_list: '<b>Scope</b>\n{items}',
  runs_empty: 'No runs yet. Run the local agent with <code>--send</code>.',
  runs_title: '<b>Latest runs</b>',
  run_missing: 'Run not found.',
  finding_missing: 'Finding not found.',
  usage_matrix: 'Usage: <code>/matrix &lt;run_id&gt;</code>',
  usage_finding: 'Usage: <code>/finding &lt;id&gt;</code>',
  logs_empty: 'The audit log is empty.',
  logs_title: '<b>Audit log</b> (last 15)',
  triage_saved: 'Saved: {state}',
  run_deleted: 'Run deleted.',
  confirm_delete: 'Delete this run and its findings?',
  btn_open: '🗺 Heatmap',
  btn_critical: '🔥 Critical',
  btn_delete: '🗑 Delete',
  btn_yes_delete: 'Yes, delete',
  btn_confirm: '✅ Confirm',
  btn_fp: '🚫 False positive',
  btn_public: '🌐 Public',
  no_critical: 'No high-severity findings in this run.',
  more_critical: '… and {n} more high findings: <code>/matrix {run}</code>',
  private_only: 'AuthDiff findings are private: use this command in your private chat with the bot.',
  agentkey: '<b>Local agent signing key</b> (yours only)\n<code>{key}</code>\n\nPut it in the agent\'s <code>.env</code> as <code>AUTHDIFF_AGENT_KEY</code>, with <code>AUTHDIFF_ADMIN_ID={id}</code>, then delete this message.',
  agentkey_closed: 'The AUTHDIFF_AGENT_KEY secret is not set: signed ingest is closed.',
};
