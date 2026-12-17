/**
 * Phish Guard (WRK-07): the pure, platform-free part — link heuristics, the k-anonymity range match and the
 * awareness quiz. No I/O here, so the Workers half and the tgcloud half run the very same rules and tests.
 *
 * `tgcloud/tgcloud/lib/phish.js` is this file compiled to JavaScript (npm run build:phish in this folder):
 * Telegram Serverless can import only files inside tgcloud/, so it gets a copy, never an edited one.
 *
 * Security rule: a link is ANALYZED, never OPENED. Nothing in this file fetches it, and no redirect is ever
 * followed — a shortener is reported as "destination hidden" instead.
 */

export type Lang = 'tr' | 'en';
export type Verdict = 'danger' | 'suspicious' | 'clean';

export interface Analysis {
  url: string;
  host: string;
  domain: string;
  score: number;
  verdict: Verdict;
  /** reason keys; their texts are in REASONS */
  reasons: string[];
  /** extra detail for a reason, e.g. the brand that is imitated */
  brand?: string;
}

/** What the caller already knows about the host from its own lists (D1 / schema.js). */
export interface ListHit {
  blocked: boolean;
  allowed: boolean;
  feed: boolean;
}

export const MAX_URL = 2048;

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'ow.ly', 'buff.ly', 'shorturl.at',
  'tiny.cc', 'rebrand.ly', 'bl.ink', 's.id', 'v.gd', 'qrco.de', 't.ly',
]);

const RISKY_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'cam', 'rest', 'buzz', 'country',
  'support', 'live', 'cfd', 'sbs', 'monster',
]);

/** Second-level suffixes, so that `garanti.com.tr` gives the domain `garanti.com.tr`, not `com.tr`. */
const TWO_LEVEL = new Set([
  'com.tr', 'gov.tr', 'org.tr', 'net.tr', 'edu.tr', 'k12.tr', 'bel.tr', 'av.tr', 'gen.tr', 'biz.tr', 'info.tr',
  'co.uk', 'org.uk', 'ac.uk', 'com.au', 'co.jp', 'com.br', 'co.in',
]);

/** Brands that phishing kits imitate most in TR and worldwide, with their real registrable domains. */
export const BRANDS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  google: ['google.com', 'google.com.tr', 'youtube.com', 'gmail.com'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'],
  amazon: ['amazon.com', 'amazon.com.tr'],
  facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'],
  netflix: ['netflix.com'],
  telegram: ['telegram.org', 't.me', 'telegram.me'],
  whatsapp: ['whatsapp.com', 'wa.me'],
  binance: ['binance.com', 'binance.tr'],
  garanti: ['garantibbva.com.tr', 'garanti.com.tr'],
  akbank: ['akbank.com'],
  ziraat: ['ziraatbank.com.tr', 'ziraat.com.tr'],
  isbank: ['isbank.com.tr'],
  yapikredi: ['yapikredi.com.tr'],
  turkcell: ['turkcell.com.tr'],
  edevlet: ['turkiye.gov.tr'],
  ptt: ['ptt.gov.tr'],
  hepsiburada: ['hepsiburada.com'],
  trendyol: ['trendyol.com'],
  sahibinden: ['sahibinden.com'],
};

const LURE = /(login|log-in|signin|verify|verification|secure|account|update|wallet|unlock|suspend|giris|dogrula|onay|sifre|hesap|odeme|kargo|iade|ceza|tebligat)/i;

const WEIGHTS: Record<string, number> = {
  userinfo: 40, ip_host: 30, punycode: 30, lookalike: 40, brand_elsewhere: 35, shortener: 20, risky_tld: 15,
  open_redirect: 15, deep_subdomains: 10, many_hyphens: 10, lure_words: 10, no_tls: 10, odd_port: 10, long_url: 5,
};

export const REASONS: Record<string, Record<Lang, string>> = {
  blocked: { tr: 'Yöneticinin kara listesinde', en: 'On the admins\' block list' },
  feed: { tr: 'Açık oltalama akışında (OpenPhish) görüldü', en: 'Seen in the public phishing feed (OpenPhish)' },
  userinfo: { tr: '"@" hilesi: gerçek adres @ işaretinden sonra başlıyor', en: '"@" trick: the real host starts after the @' },
  ip_host: { tr: 'Alan adı yerine çıplak IP adresi', en: 'A bare IP address instead of a domain' },
  punycode: { tr: 'Punycode (xn--): benzer görünen harflerle sahte alan adı olabilir', en: 'Punycode (xn--): may spell a look-alike domain' },
  lookalike: { tr: '{brand} adresine çok benziyor ama o değil (yazım hilesi)', en: 'Looks like {brand} but is not (typosquatting)' },
  brand_elsewhere: { tr: '{brand} adı, {brand} olmayan bir alan adında geçiyor', en: '{brand} appears inside a domain that is not {brand}\'s' },
  shortener: { tr: 'Kısaltılmış link: gerçek hedef gizli (yönlendirmeyi bilerek takip etmiyoruz)', en: 'Shortened link: the destination is hidden (we deliberately do not follow redirects)' },
  risky_tld: { tr: 'Oltalamada sık kullanılan bir uzantı', en: 'A top-level domain often used for phishing' },
  open_redirect: { tr: 'Parametrede başka bir adres var (açık yönlendirme)', en: 'Another address inside a parameter (open redirect)' },
  deep_subdomains: { tr: 'Çok fazla alt alan adı', en: 'Too many subdomain levels' },
  many_hyphens: { tr: 'Alan adında çok fazla tire', en: 'Too many hyphens in the host' },
  lure_words: { tr: 'Tuzak kelimeler (giriş, doğrula, hesap, kargo…)', en: 'Lure words (login, verify, account, parcel…)' },
  no_tls: { tr: 'Şifresiz bağlantı (http)', en: 'Unencrypted connection (http)' },
  odd_port: { tr: 'Standart dışı port', en: 'Non-standard port' },
  long_url: { tr: 'Aşırı uzun adres', en: 'Unusually long URL' },
};

export function reasonText(key: string, lang: Lang, brand?: string): string {
  const r = REASONS[key];
  return (r ? r[lang] : key).replaceAll('{brand}', brand ?? '');
}

/** The first http(s) link or bare domain in a text; null when there is none. */
export function extractUrl(text: string): string | null {
  const s = String(text ?? '');
  const full = s.match(/\bhttps?:\/\/[^\s<>"']+/i);
  if (full) return full[0];
  const bare = s.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s<>"']*)?/i);
  return bare ? `http://${bare[0]}` : null;
}

/** Parses a link for analysis only. Throws a plain Error with a user-safe message. */
export function parseLink(raw: string): URL {
  const s = String(raw ?? '').trim();
  if (!s) throw new Error('Send a link, e.g. /check https://example.com/login');
  if (s.length > MAX_URL) throw new Error(`Link too long (max ${MAX_URL} characters).`);
  const found = extractUrl(s);
  if (!found) throw new Error('No link found in the text.');
  let u: URL;
  try {
    u = new URL(found);
  } catch {
    throw new Error('That is not a valid link.');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http and https links can be checked.');
  return u;
}

const isIpv4 = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
const isIp = (h: string) => isIpv4(h) || h.startsWith('[') || h.includes(':');

/** The registrable domain: `a.b.garanti.com.tr` → `garanti.com.tr`, `x.evil.xyz` → `evil.xyz`. */
export function registrableDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (isIp(h)) return h;
  const labels = h.split('.');
  if (labels.length <= 2) return h;
  const lastTwo = labels.slice(-2).join('.');
  return TWO_LEVEL.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

/** The host and every parent domain down to the registrable one — what a list lookup has to try. */
export function hostCandidates(host: string): string[] {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (isIp(h)) return [h];
  const domain = registrableDomain(h);
  const out: string[] = [];
  let cur = h;
  while (cur.length >= domain.length && out.length < 8) {
    out.push(cur);
    if (cur === domain) break;
    cur = cur.slice(cur.indexOf('.') + 1);
  }
  return out;
}

/** Normalizes an admin's list entry: a bare host name, no scheme, path or wildcard. */
export function parseHost(raw: string): string {
  let s = String(raw ?? '').trim().toLowerCase();
  if (/^https?:\/\//.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      throw new Error('Not a valid host.');
    }
  }
  s = s.replace(/^\*\./, '').replace(/\.$/, '');
  if (!/^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/.test(s) && !isIpv4(s)) throw new Error('Not a valid host name.');
  if (s.length > 253) throw new Error('Host name too long.');
  return s;
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0]!;
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j]!;
      prev[j] = Math.min(prev[j]! + 1, prev[j - 1]! + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length]!;
}

/** Digits that kits swap for letters: paypa1, g00gle, micr0soft. */
const unleet = (s: string) => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm');

function brandSignal(host: string, domain: string): { reason: string; brand: string } | null {
  if (Object.values(BRANDS).some((official) => official.includes(domain))) return null; // the real site
  const sld = domain.split('.')[0] ?? '';
  // the whole name and each hyphen part: paypa1-secure → paypa1secure, paypa1, secure
  const names = [sld.replace(/-/g, ''), ...sld.split('-')].filter((n) => n.length >= 4);
  const labels = host.split(/[-.]/);
  for (const brand of Object.keys(BRANDS)) {
    const near = (n: string) => n !== brand && (levenshtein(n, brand) <= (brand.length >= 8 ? 2 : 1) || unleet(n) === brand);
    if (brand.length >= 5 && names.some(near)) return { reason: 'lookalike', brand };
    // a short brand (ptt) must be a whole label; a long one may hide inside a label (garantibonus)
    if (labels.includes(brand) || (brand.length >= 5 && host.replace(/[-.]/g, '').includes(brand))) {
      return { reason: 'brand_elsewhere', brand };
    }
  }
  return null;
}

/**
 * Scores a link from what it looks like, plus what the caller's lists say. Allow-listed → clean, block list
 * or feed → danger; otherwise heuristics: ≥ 60 danger, ≥ 25 suspicious. A clean verdict means "no red flags
 * found", never "safe".
 */
export function analyze(raw: string, lists: ListHit = { blocked: false, allowed: false, feed: false }): Analysis {
  const u = parseLink(raw);
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const domain = registrableDomain(host);
  const base = { url: u.toString(), host, domain };
  if (lists.blocked || lists.feed) {
    const reasons = [...(lists.blocked ? ['blocked'] : []), ...(lists.feed ? ['feed'] : [])];
    return { ...base, score: 100, verdict: 'danger', reasons };
  }
  if (lists.allowed) return { ...base, score: 0, verdict: 'clean', reasons: [] };

  const reasons: string[] = [];
  let brand: string | undefined;
  // `new URL` drops the userinfo into username/password: `https://paypal.com@evil.test/` has host evil.test
  if (u.username || u.password || /^[a-z]+:\/\/[^/?#]*@/i.test(raw.trim())) reasons.push('userinfo');
  if (isIp(host)) reasons.push('ip_host');
  if (host.split('.').some((l) => l.startsWith('xn--'))) reasons.push('punycode');
  if (!isIp(host)) {
    const b = brandSignal(host, domain);
    if (b) {
      reasons.push(b.reason);
      brand = b.brand;
    }
  }
  if (SHORTENERS.has(domain) || SHORTENERS.has(host)) reasons.push('shortener');
  if (RISKY_TLDS.has(host.split('.').at(-1) ?? '')) reasons.push('risky_tld');
  if ([...u.searchParams.values()].some((v) => /^(https?:)?\/\//i.test(v))) reasons.push('open_redirect');
  if (!isIp(host) && host.split('.').length > 4) reasons.push('deep_subdomains');
  if ((host.match(/-/g) ?? []).length >= 3) reasons.push('many_hyphens');
  if (LURE.test(host + u.pathname)) reasons.push('lure_words');
  if (u.protocol === 'http:') reasons.push('no_tls');
  if (u.port && u.port !== '80' && u.port !== '443') reasons.push('odd_port');
  if (raw.length > 150) reasons.push('long_url');

  const score = Math.min(100, reasons.reduce((s, r) => s + (WEIGHTS[r] ?? 0), 0));
  const verdict: Verdict = score >= 60 ? 'danger' : score >= 25 ? 'suspicious' : 'clean';
  return { ...base, score, verdict, reasons, ...(brand ? { brand } : {}) };
}

// ── k-anonymity password check ──────────────────────────────────────────────────────────────────────────────

/** A SHA-1 digest as 40 upper-case hex characters, or null. The bot never accepts anything else. */
export function parseSha1(raw: string): string | null {
  const s = String(raw ?? '').trim();
  return /^[0-9a-fA-F]{40}$/.test(s) ? s.toUpperCase() : null;
}

/** Only these 5 characters ever leave: https://api.pwnedpasswords.com/range/<prefix> */
export const rangeUrl = (sha1: string) => `https://api.pwnedpasswords.com/range/${sha1.slice(0, 5).toUpperCase()}`;

export const isPrefix = (p: string) => /^[0-9A-F]{5}$/.test(String(p ?? ''));

/**
 * Finds the 35-character suffix in a range response (`SUFFIX:COUNT` lines). Padding lines have count 0,
 * so they never match as a breach. Returns how many times the password was seen; 0 = not found.
 */
export function matchRange(body: string, sha1: string): number {
  const suffix = sha1.slice(5).toUpperCase();
  for (const line of String(body ?? '').split('\n')) {
    const [s, n] = line.trim().split(':');
    if (s === suffix) return Number(n) || 0;
  }
  return 0;
}

// ── awareness quiz ──────────────────────────────────────────────────────────────────────────────────────────

export interface Scenario {
  phish: boolean;
  text: Record<Lang, string>;
  why: Record<Lang, string>;
}

export const QUIZ: Scenario[] = [
  {
    phish: true,
    text: { tr: 'SMS: "PTT: Kargonuz adres eksikliğinden bekliyor. 24 saat içinde güncelleyin: ptt-kargo-takip.xyz/odeme"', en: 'SMS: "PTT: your parcel is held, address missing. Update within 24 h: ptt-kargo-takip.xyz/odeme"' },
    why: { tr: 'PTT\'nin alan adı ptt.gov.tr. .xyz uzantısı, aciliyet baskısı ve küçük bir "ödeme" isteği klasik kargo oltalamasıdır.', en: 'PTT\'s domain is ptt.gov.tr. A .xyz domain, urgency and a small "fee" are the classic parcel lure.' },
  },
  {
    phish: false,
    text: { tr: 'E-posta: "Şifreniz değiştirildi. Siz yapmadıysanız uygulamayı açıp Ayarlar > Güvenlik bölümüne gidin." (link yok)', en: 'Email: "Your password was changed. If this wasn\'t you, open the app and go to Settings > Security." (no link)' },
    why: { tr: 'Link yok, bilgi istenmiyor, seni kendi uygulamana yönlendiriyor. Yine de emin değilsen uygulamayı kendin aç.', en: 'No link, no data asked for, it sends you to your own app. When unsure, open the app yourself.' },
  },
  {
    phish: true,
    text: { tr: 'Telegram DM: "Premium hediye kazandın! Almak için telegram-premium-gift.click adresinde telefon numaranı ve kodu gir."', en: 'Telegram DM: "You won Premium! Enter your phone number and the code at telegram-premium-gift.click."' },
    why: { tr: 'Telegram giriş kodunu asla bir siteye yazmazsın. Bu, hesap ele geçirme saldırısıdır.', en: 'You never type a Telegram login code into a website. This is an account-takeover attack.' },
  },
  {
    phish: true,
    text: { tr: 'E-posta: "Microsoft 365 oturumunuz sona erdi" — link: https://login.microsoftonline.com@secure-auth.top/', en: 'Email: "Your Microsoft 365 session expired" — link: https://login.microsoftonline.com@secure-auth.top/' },
    why: { tr: '"@" işaretinden önceki her şey kullanıcı adıdır; gerçek adres secure-auth.top.', en: 'Everything before "@" is a user name; the real host is secure-auth.top.' },
  },
  {
    phish: false,
    text: { tr: 'Banka uygulamasında bildirim: "Kartınızla 249 TL işlem yapıldı." Link yok, bildirim uygulamanın içinde.', en: 'Bank app notification: "249 TL was charged to your card." No link, inside the app.' },
    why: { tr: 'Resmi uygulamanın içinden gelen ve hiçbir şey istemeyen bir bildirim. Şüphelenirsen bankayı arka yüzdeki numaradan ara.', en: 'A notification inside the official app that asks for nothing. If in doubt, call the number on your card.' },
  },
  {
    phish: true,
    text: { tr: 'SMS: "e-Devlet: Adınıza 3.250 TL vergi iadesi var. Başvuru: turkiye-gov-iade.com"', en: 'SMS: "e-Devlet: a 3,250 TL tax refund is waiting. Apply: turkiye-gov-iade.com"' },
    why: { tr: 'e-Devlet yalnızca turkiye.gov.tr\'dir. "İade" ve "ceza" en çok kullanılan yemlerdir.', en: 'e-Devlet is only turkiye.gov.tr. "Refund" and "fine" are the most used lures.' },
  },
  {
    phish: true,
    text: { tr: 'E-posta: "PayPal hesabınız kısıtlandı" — link: https://paypa1-secure.com/verify', en: 'Email: "Your PayPal account is limited" — link: https://paypa1-secure.com/verify' },
    why: { tr: '"paypa1": l yerine 1 rakamı. Yazım hilesi (typosquatting).', en: '"paypa1": the digit 1 instead of l. Typosquatting.' },
  },
  {
    phish: false,
    text: { tr: 'Hocadan e-posta: "Ödev teslim tarihi 17.12; ayrıntılar ders sitesinde." Link: keyvanarasteh.github.io', en: 'Email from the lecturer: "Assignment due 17.12; details on the course site." Link: keyvanarasteh.github.io' },
    why: { tr: 'Beklediğin bir konu, bilinen bir adres, ne şifre ne ödeme istiyor.', en: 'An expected topic, a known address, asks for no password and no payment.' },
  },
  {
    phish: true,
    text: { tr: 'QR kodlu afiş: "Ücretsiz kampüs Wi-Fi için tara" → açılan sayfa üniversite e-posta şifreni istiyor.', en: 'QR poster: "Scan for free campus Wi-Fi" → the page asks for your university email password.' },
    why: { tr: 'QR oltalaması (quishing): adresi göremezsin. Wi-Fi için e-posta şifresi istenmez.', en: 'QR phishing (quishing): you cannot see the address. Wi-Fi never needs your email password.' },
  },
  {
    phish: true,
    text: { tr: 'WhatsApp: "Anne, numaram değişti, acil 5.000 TL lazım, şu IBAN\'a atar mısın?"', en: 'WhatsApp: "Mum, new number, I urgently need 5,000 TL, can you send it to this IBAN?"' },
    why: { tr: 'Yeni numara + acil para = sosyal mühendislik. Eski numarayı arayarak doğrula.', en: 'New number + urgent money = social engineering. Verify by calling the old number.' },
  },
];

export const TIPS: Record<Lang, string>[] = [
  { tr: 'Linke tıklamadan önce üzerine uzun bas ve gerçek alan adını oku. Önemli olan sondan bir önceki kısım: giris.garanti.com.tr.evil.xyz aslında evil.xyz.', en: 'Long-press a link and read the real domain before you tap. What matters is the end: login.garanti.com.tr.evil.xyz is really evil.xyz.' },
  { tr: 'Aciliyet bir alarm işaretidir: "24 saat içinde", "hesabınız kapanacak" gibi ifadeler düşünmeni engellemek içindir.', en: 'Urgency is a red flag: "within 24 hours" and "your account will be closed" are there to stop you thinking.' },
  { tr: 'Telegram, WhatsApp veya banka kodunu kimseyle paylaşma; o kodu isteyen kişi saldırgandır.', en: 'Never share a Telegram, WhatsApp or bank code; whoever asks for it is the attacker.' },
  { tr: 'Aynı şifreyi iki yerde kullanma. Bir sızıntı hepsini açar; bir parola yöneticisi kullan.', en: 'Do not reuse a password. One breach opens them all; use a password manager.' },
  { tr: 'İki adımlı doğrulamayı aç; mümkünse SMS yerine uygulama veya güvenlik anahtarı kullan.', en: 'Turn on two-step verification; prefer an app or a security key over SMS.' },
  { tr: 'Kısaltılmış linkler hedefi gizler. Emin değilsen /check ile kontrol et; biz linki açmayız.', en: 'Short links hide the destination. When unsure, run /check; we never open the link.' },
  { tr: 'Şüpheli bir mesaj geldiğinde cevap verme; kurumun resmi uygulamasını veya numarasını kendin aç.', en: 'When a message looks off, do not reply; open the official app or number yourself.' },
];
