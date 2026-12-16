import type { Dictionary } from '@workers-lab/engine';

export const tr: Dictionary = {
  domain_usage: 'Kullanım: /domain add &lt;kök-alan&gt; | /domain del &lt;kök-alan&gt; | /domain list',
  domain_empty: 'İzinli kök alan listesi boş (fail-closed). Önce /domain add &lt;alan&gt; ekleyin.',
  domain_added: 'İzinli kök alan eklendi: <code>{domain}</code>',
  domain_deleted: 'İzinli kök alan silindi: <code>{domain}</code>',
  domain_list_title: '<b>İzinli Kök Alanlar (CT İzleme)</b>',
  scan_denied: 'Reddedildi (fail-closed): <code>{domain}</code> izinli kök alan listesinde değil.',
  scan_done: '<b>CT Taraması Tamamlandı</b> (<code>{domain}</code>)\nToplam benzersiz: {total}\nYeni bulunan: {added}',
  sub_empty: 'Henüz keşfedilmiş alt alan adı yok.',
  sub_title: '<b>Keşfedilen Alt Alan Adları (CT)</b>',
  ip_usage: 'Kullanım: /ip &lt;genel-ipv4-veya-ipv6&gt;',
  quota_exceeded: 'Günlük IP sorgu kotanız doldu ({limit}/gün). Yarın UTC 00:00 sonrası tekrar deneyin.',
  quota_status: 'Günlük IP itibar sorgu kotanız: <b>{used}/{limit}</b> (kalan: {remaining}).',
};

export const en: Dictionary = {
  domain_usage: 'Usage: /domain add &lt;root-domain&gt; | /domain del &lt;root-domain&gt; | /domain list',
  domain_empty: 'Allowed root domain list is empty (fail-closed). Add one first with /domain add &lt;domain&gt;.',
  domain_added: 'Added allow-listed root domain: <code>{domain}</code>',
  domain_deleted: 'Removed root domain: <code>{domain}</code>',
  domain_list_title: '<b>Allow-Listed Root Domains (CT Monitor)</b>',
  scan_denied: 'Refused (fail-closed): <code>{domain}</code> is not in the allow-listed root domains.',
  scan_done: '<b>CT Poll Complete</b> (<code>{domain}</code>)\nTotal unique: {total}\nNewly discovered: {added}',
  sub_empty: 'No subdomains discovered yet.',
  sub_title: '<b>Discovered Subdomains (CT)</b>',
  ip_usage: 'Usage: /ip &lt;public-ipv4-or-ipv6&gt;',
  quota_exceeded: 'Daily IP lookup quota exceeded ({limit}/day). Resets at 00:00 UTC.',
  quota_status: 'Daily IP reputation lookup quota: <b>{used}/{limit}</b> (remaining: {remaining}).',
};
