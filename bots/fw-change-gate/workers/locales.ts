import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  policy_text:
    '<b>Firewall Change Gate Politikası</b>\n' +
    '• Zone kontrolü kapalı başlar (fail-closed): yalnızca /zone_add ile tanımlı zone çiftleri kabul edilir.\n' +
    '• Risk puanı 0–100 arası deterministik hesaplanır (LOW &lt;25, MEDIUM 25–49, HIGH 50–74, CRITICAL ≥75).\n' +
    '• <b>Four-Eyes:</b> HIGH/CRITICAL kurallar çoklu admin ortamında 2 farklı admin onayı gerektirir (kendin onaylayamazsın).\n' +
    '• <b>TTL:</b> Tüm geçici kurallar 1–168 saat arası TTL taşır; süresi dolanlar cron ile işaretlenir ve rollback uyarısı gönderilir.',
  zone_saved: 'Zone kaydedildi: <b>{name}</b> ({cidr}, trust: <code>{trust}</code>)',
  zone_deleted: 'Zone silindi: <b>{name}</b>',
  zone_missing: 'Zone bulunamadı: <b>{name}</b>',
  zones_empty: 'Tanımlı firewall zone yok. Önce /zone_add ile ekleyin.',
  zones_header: '<b>İzinli Firewall Zone Listesi</b>',
  zone_refused: 'Reddedildi (fail-closed): <code>{zoneIn}</code> → <code>{zoneOut}</code> zone izin listesinde yok.',
  no_records: 'Kayıt bulunamadı.',
  audit_header: '<b>Son Denetim Kayıtları</b>',
  rollback_title: '<b>Rollback CLI &amp; Değişiklik Raporu ({id})</b>',
};

export const en: Dictionary = {
  policy_text:
    '<b>Firewall Change Gate Policy</b>\n' +
    '• Fail-closed zone gate: only zone pairs configured via /zone_add are accepted.\n' +
    '• Deterministic risk score 0–100 (LOW &lt;25, MEDIUM 25–49, HIGH 50–74, CRITICAL ≥75).\n' +
    '• <b>Four-Eyes:</b> HIGH/CRITICAL changes require 2 distinct admin approvals when multiple admins are configured.\n' +
    '• <b>TTL:</b> Every temporary rule carries a 1–168h TTL; expired rules are flagged by cron with rollback CLI alerts.',
  zone_saved: 'Zone saved: <b>{name}</b> ({cidr}, trust: <code>{trust}</code>)',
  zone_deleted: 'Zone deleted: <b>{name}</b>',
  zone_missing: 'Zone not found: <b>{name}</b>',
  zones_empty: 'No firewall zones configured. Add one with /zone_add first.',
  zones_header: '<b>Allow-Listed Firewall Zones</b>',
  zone_refused: 'Refused (fail-closed): <code>{zoneIn}</code> → <code>{zoneOut}</code> is not in the zone allow-list.',
  no_records: 'No matching records found.',
  audit_header: '<b>Recent Audit Log</b>',
  rollback_title: '<b>Rollback CLI &amp; Change Report ({id})</b>',
};
