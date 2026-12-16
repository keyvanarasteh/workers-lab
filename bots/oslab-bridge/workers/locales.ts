import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  runs_title: '<b>os-lab Telemetri Koşuları (Son 10)</b>',
  runs_empty: 'Henüz kayıtlı VM veya MobSF tarama özeti yok.',
  run_usage: 'Kullanım: <code>/run &lt;run_id&gt;</code>',
  run_not_found: 'Bu kimlikte bir telemetri kaydı bulunamadı.',
  scope_empty: '<b>Kapsam Kapalı (Fail-Closed)</b>\n<code>ALLOWED_SCOPE</code> boş olduğu için tüm ingest istekleri 403 ile reddedilir.',
  scope_title: '<b>Yetkili os-lab Kapsamı (ALLOWED_SCOPE)</b>',
  scope_footer: 'Yalnızca bu listedeki yerel os-lab VM\'lerinden gelen HMAC-SHA256 imzalı pasif özetler kabul edilir.',
  btn_ack: 'İncelendi',
  btn_crit: 'Kritik İşaretle',
  btn_del: 'Sil',
  triage_ack_done: 'Kayıt "İncelendi" olarak işaretlendi.',
  triage_crit_done: 'Kayıt "Kritik" olarak işaretlendi.',
  triage_del_done: 'Kayıt D1 ve önbellekten kalıcı olarak silindi.',
  triage_admin_only: 'Bu triyaj işlemi yalnızca yöneticiler (ADMIN_CHAT_IDS) içindir.',
};

export const en: Dictionary = {
  runs_title: '<b>os-lab Telemetry Runs (Latest 10)</b>',
  runs_empty: 'No VM or MobSF scan summaries recorded yet.',
  run_usage: 'Usage: <code>/run &lt;run_id&gt;</code>',
  run_not_found: 'No telemetry run found with that ID.',
  scope_empty: '<b>Scope Closed (Fail-Closed)</b>\n<code>ALLOWED_SCOPE</code> is empty, so all ingest requests are rejected with 403.',
  scope_title: '<b>Authorized os-lab Scope (ALLOWED_SCOPE)</b>',
  scope_footer: 'Only HMAC-SHA256 signed passive summaries from these local os-lab VMs are accepted.',
  btn_ack: 'Reviewed',
  btn_crit: 'Flag Critical',
  btn_del: 'Delete',
  triage_ack_done: 'Run marked as Reviewed.',
  triage_crit_done: 'Run flagged as Critical.',
  triage_del_done: 'Run permanently deleted from D1 and cache.',
  triage_admin_only: 'This triage action is restricted to admins (ADMIN_CHAT_IDS).',
};
