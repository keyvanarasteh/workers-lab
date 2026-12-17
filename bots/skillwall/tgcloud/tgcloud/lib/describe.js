// Finding detail in the reader's language. Shared by both halves (plain JS, no imports, like scanner.js).
//
// The scanner stays language-neutral: every finding carries `params` (a count, a path, a host or a
// quoted piece of the file). Quoted text is never translated; only the sentence around it is.
// Findings stored before `params` existed have none: their English `detail` is shown as it was.

const TEXT = {
  tr: {
    TAG_SMUGGLING: (p) => `${p.n} görünmez Unicode tag karakteri`,
    BIDI_OVERRIDE: (p) => `${p.n} yazı yönünü çeviren karakter`,
    INVISIBLE_CHAR: (p) => `${p.n} sıfır genişlikli (görünmez) karakter`,
    OBFUSCATED_PAYLOAD: (p) => `base64 çözülünce: ${p.text}`,
    HOMOGLYPH: (p) => `"${p.word}", "${p.looks}" gibi görünüyor ama benzer harflerle yazılmış`,
    PROMPT_INJECTION: (p) => `yakalanan cümle: ${p.text}`,
    TOOL_OVERRIDE: (p) => `yakalanan ifade: ${p.text}`,
    HIDDEN_COMMENT: (p) => `gizli yorum: ${p.text}`,
    REMOTE_EXEC: (p) => `yakalanan komut: ${p.text}`,
    LOCAL_EXEC: (p) => `yerel komut çalıştırıyor: ${p.text}`,
    ENV_INJECTION: (p) => `tehlikeli ortam değişkeni ayarlıyor: ${p.text}`,
    SECRET_EXFIL: (p) => `${p.path} dosyasını okuyup veriyi dışarı gönderiyor`,
    AGENT_PERSISTENCE: (p) => `ajan veya sistem kalıcılık dosyasını değiştiriyor: ${p.path}`,
    MARKDOWN_EXFIL: (p) => `Markdown resmi üzerinden ${p.host} adresine veri sızdırıyor`,
    DNS_EXFIL: (p) => `komut çıktısını DNS sorgusunun içine gizliyor: ${p.text}`,
    SECRET_PATH_MENTION: (p) => `${p.path} adı geçiyor (aynı talimatta okuma + gönderme yok)`,
    UNLISTED_EGRESS: (p) => `izin listesinde olmayan adrese istek: ${p.host}`,
  },
  en: {
    TAG_SMUGGLING: (p) => `${p.n} invisible Unicode tag characters`,
    BIDI_OVERRIDE: (p) => `${p.n} bidirectional override characters`,
    INVISIBLE_CHAR: (p) => `${p.n} zero-width characters`,
    OBFUSCATED_PAYLOAD: (p) => `base64 decodes to: ${p.text}`,
    HOMOGLYPH: (p) => `"${p.word}" looks like "${p.looks}"`,
    PROMPT_INJECTION: (p) => p.text,
    TOOL_OVERRIDE: (p) => p.text,
    HIDDEN_COMMENT: (p) => p.text,
    REMOTE_EXEC: (p) => p.text,
    LOCAL_EXEC: (p) => `runs local command: ${p.text}`,
    ENV_INJECTION: (p) => `sets dangerous environment variable ${p.text}`,
    SECRET_EXFIL: (p) => `reads ${p.path} and sends data out`,
    AGENT_PERSISTENCE: (p) => `modifies agent or shell persistence target ${p.path}`,
    MARKDOWN_EXFIL: (p) => `markdown image exfiltration to ${p.host}`,
    DNS_EXFIL: (p) => `hides command output in a DNS lookup: ${p.text}`,
    SECRET_PATH_MENTION: (p) => `mentions ${p.path} (no read + send in the same instruction)`,
    UNLISTED_EGRESS: (p) => `request to unlisted host ${p.host}`,
  },
};

/** Plain text (not HTML-escaped) describing one finding in `locale` ('tr' or anything else = English). */
export function describe(finding, locale) {
  const f = finding || {};
  const fallback = typeof f.detail === 'string' ? f.detail : '';
  const p = f.params;
  if (!p || typeof p !== 'object') return fallback;
  const make = (locale === 'tr' ? TEXT.tr : TEXT.en)[f.code];
  if (!make) return fallback;
  const out = make(p);
  return typeof out === 'string' && !out.includes('undefined') ? out : fallback;
}

/** 'tr' for a Telegram language_code like "tr" or "tr-TR", otherwise 'en'. */
export function localeOf(languageCode) {
  return String(languageCode || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
}
