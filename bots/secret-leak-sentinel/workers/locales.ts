export const tr = {
  sentinel_status:
    '<b>WRK-11 Secret-Leak Sentinel</b>\n' +
    'Durum: <code>Aktif</code>\n' +
    'Toplam Uyari: <b>{total}</b> (Acik: <b>{open}</b>)\n' +
    'Abone Sohbet: <b>{subs}</b>',
  alerts_empty: 'Henuz tespit edilen bir secret sizintisi yok.',
  alerts_title: '<b>Son Secret Sizinti Uyarilari</b>',
  alert_not_found: 'Uyari bulunamadi.',
  sub_ok: 'Bu sohbet WRK-11 secret sizinti uyarilarina eklendi.',
  unsub_ok: 'Bu sohbet WRK-11 uyarilarindan cikarildi.',
  ack_ok: 'Uyari onaylandi (acknowledged).',
  fp_ok: 'Uyari yanlis alarm (false positive) olarak isaretlendi.',
  revoke_steps:
    '<b>Iptal (Revoke) Kontrol Listesi</b>\n' +
    '1. Sizan anahtari ilgili saglayicida hemen iptal et / yenile.\n' +
    '2. Commit gecmisini <code>git filter-repo</code> veya BFG ile temizle ve force-push yap.\n' +
    '3. Saglayici erisim loglarinda yetkisiz kullanim kontrolu yap.',
};

export const en = {
  sentinel_status:
    '<b>WRK-11 Secret-Leak Sentinel</b>\n' +
    'Status: <code>Active</code>\n' +
    'Total Alerts: <b>{total}</b> (Open: <b>{open}</b>)\n' +
    'Subscribed Chats: <b>{subs}</b>',
  alerts_empty: 'No secret leaks detected yet.',
  alerts_title: '<b>Recent Secret Leak Alerts</b>',
  alert_not_found: 'Alert not found.',
  sub_ok: 'This chat is now subscribed to WRK-11 secret leak alerts.',
  unsub_ok: 'This chat has been unsubscribed from WRK-11 alerts.',
  ack_ok: 'Alert marked as acknowledged.',
  fp_ok: 'Alert marked as false positive.',
  revoke_steps:
    '<b>Secret Revocation Checklist</b>\n' +
    '1. Immediately revoke and rotate the exposed credential at its provider.\n' +
    '2. Purge the secret from Git history with <code>git filter-repo</code> or BFG.\n' +
    '3. Audit provider access logs for unauthorized usage.',
};
