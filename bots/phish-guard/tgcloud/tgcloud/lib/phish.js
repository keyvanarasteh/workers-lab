// GENERATED from bots/phish-guard/workers/phish.ts (esbuild transform) — edit the .ts file, then regenerate.
const MAX_URL = 2048;
const SHORTENERS = /* @__PURE__ */ new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "ow.ly",
  "buff.ly",
  "shorturl.at",
  "tiny.cc",
  "rebrand.ly",
  "bl.ink",
  "s.id",
  "v.gd",
  "qrco.de",
  "t.ly"
]);
const RISKY_TLDS = /* @__PURE__ */ new Set([
  "zip",
  "mov",
  "xyz",
  "top",
  "click",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "icu",
  "cam",
  "rest",
  "buzz",
  "country",
  "support",
  "live",
  "cfd",
  "sbs",
  "monster"
]);
const TWO_LEVEL = /* @__PURE__ */ new Set([
  "com.tr",
  "gov.tr",
  "org.tr",
  "net.tr",
  "edu.tr",
  "k12.tr",
  "bel.tr",
  "av.tr",
  "gen.tr",
  "biz.tr",
  "info.tr",
  "co.uk",
  "org.uk",
  "ac.uk",
  "com.au",
  "co.jp",
  "com.br",
  "co.in"
]);
const BRANDS = {
  paypal: ["paypal.com"],
  google: ["google.com", "google.com.tr", "youtube.com", "gmail.com"],
  apple: ["apple.com", "icloud.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
  amazon: ["amazon.com", "amazon.com.tr"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  netflix: ["netflix.com"],
  telegram: ["telegram.org", "t.me", "telegram.me"],
  whatsapp: ["whatsapp.com", "wa.me"],
  binance: ["binance.com", "binance.tr"],
  garanti: ["garantibbva.com.tr", "garanti.com.tr"],
  akbank: ["akbank.com"],
  ziraat: ["ziraatbank.com.tr", "ziraat.com.tr"],
  isbank: ["isbank.com.tr"],
  yapikredi: ["yapikredi.com.tr"],
  turkcell: ["turkcell.com.tr"],
  edevlet: ["turkiye.gov.tr"],
  ptt: ["ptt.gov.tr"],
  hepsiburada: ["hepsiburada.com"],
  trendyol: ["trendyol.com"],
  sahibinden: ["sahibinden.com"]
};
const LURE = /(login|log-in|signin|verify|verification|secure|account|update|wallet|unlock|suspend|giris|dogrula|onay|sifre|hesap|odeme|kargo|iade|ceza|tebligat)/i;
const WEIGHTS = {
  userinfo: 40,
  ip_host: 30,
  punycode: 30,
  lookalike: 40,
  brand_elsewhere: 35,
  shortener: 20,
  risky_tld: 15,
  open_redirect: 15,
  deep_subdomains: 10,
  many_hyphens: 10,
  lure_words: 10,
  no_tls: 10,
  odd_port: 10,
  long_url: 5
};
const REASONS = {
  blocked: { tr: "Y\xF6neticinin kara listesinde", en: "On the admins' block list" },
  feed: { tr: "A\xE7\u0131k oltalama ak\u0131\u015F\u0131nda (OpenPhish) g\xF6r\xFCld\xFC", en: "Seen in the public phishing feed (OpenPhish)" },
  userinfo: { tr: '"@" hilesi: ger\xE7ek adres @ i\u015Faretinden sonra ba\u015Fl\u0131yor', en: '"@" trick: the real host starts after the @' },
  ip_host: { tr: "Alan ad\u0131 yerine \xE7\u0131plak IP adresi", en: "A bare IP address instead of a domain" },
  punycode: { tr: "Punycode (xn--): benzer g\xF6r\xFCnen harflerle sahte alan ad\u0131 olabilir", en: "Punycode (xn--): may spell a look-alike domain" },
  lookalike: { tr: "{brand} adresine \xE7ok benziyor ama o de\u011Fil (yaz\u0131m hilesi)", en: "Looks like {brand} but is not (typosquatting)" },
  brand_elsewhere: { tr: "{brand} ad\u0131, {brand} olmayan bir alan ad\u0131nda ge\xE7iyor", en: "{brand} appears inside a domain that is not {brand}'s" },
  shortener: { tr: "K\u0131salt\u0131lm\u0131\u015F link: ger\xE7ek hedef gizli (y\xF6nlendirmeyi bilerek takip etmiyoruz)", en: "Shortened link: the destination is hidden (we deliberately do not follow redirects)" },
  risky_tld: { tr: "Oltalamada s\u0131k kullan\u0131lan bir uzant\u0131", en: "A top-level domain often used for phishing" },
  open_redirect: { tr: "Parametrede ba\u015Fka bir adres var (a\xE7\u0131k y\xF6nlendirme)", en: "Another address inside a parameter (open redirect)" },
  deep_subdomains: { tr: "\xC7ok fazla alt alan ad\u0131", en: "Too many subdomain levels" },
  many_hyphens: { tr: "Alan ad\u0131nda \xE7ok fazla tire", en: "Too many hyphens in the host" },
  lure_words: { tr: "Tuzak kelimeler (giri\u015F, do\u011Frula, hesap, kargo\u2026)", en: "Lure words (login, verify, account, parcel\u2026)" },
  no_tls: { tr: "\u015Eifresiz ba\u011Flant\u0131 (http)", en: "Unencrypted connection (http)" },
  odd_port: { tr: "Standart d\u0131\u015F\u0131 port", en: "Non-standard port" },
  long_url: { tr: "A\u015F\u0131r\u0131 uzun adres", en: "Unusually long URL" }
};
function reasonText(key, lang, brand) {
  const r = REASONS[key];
  return (r ? r[lang] : key).replaceAll("{brand}", brand ?? "");
}
function extractUrl(text) {
  const s = String(text ?? "");
  const full = s.match(/\bhttps?:\/\/[^\s<>"']+/i);
  if (full) return full[0];
  const bare = s.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s<>"']*)?/i);
  return bare ? `http://${bare[0]}` : null;
}
function parseLink(raw) {
  const s = String(raw ?? "").trim();
  if (!s) throw new Error("Send a link, e.g. /check https://example.com/login");
  if (s.length > MAX_URL) throw new Error(`Link too long (max ${MAX_URL} characters).`);
  const found = extractUrl(s);
  if (!found) throw new Error("No link found in the text.");
  let u;
  try {
    u = new URL(found);
  } catch {
    throw new Error("That is not a valid link.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("Only http and https links can be checked.");
  return u;
}
const isIpv4 = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
const isIp = (h) => isIpv4(h) || h.startsWith("[") || h.includes(":");
function registrableDomain(host) {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (isIp(h)) return h;
  const labels = h.split(".");
  if (labels.length <= 2) return h;
  const lastTwo = labels.slice(-2).join(".");
  return TWO_LEVEL.has(lastTwo) ? labels.slice(-3).join(".") : lastTwo;
}
function hostCandidates(host) {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (isIp(h)) return [h];
  const domain = registrableDomain(h);
  const out = [];
  let cur = h;
  while (cur.length >= domain.length && out.length < 8) {
    out.push(cur);
    if (cur === domain) break;
    cur = cur.slice(cur.indexOf(".") + 1);
  }
  return out;
}
function parseHost(raw) {
  let s = String(raw ?? "").trim().toLowerCase();
  if (/^https?:\/\//.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      throw new Error("Not a valid host.");
    }
  }
  s = s.replace(/^\*\./, "").replace(/\.$/, "");
  if (!/^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/.test(s) && !isIpv4(s)) throw new Error("Not a valid host name.");
  if (s.length > 253) throw new Error("Host name too long.");
  return s;
}
function levenshtein(a, b) {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length];
}
const unleet = (s) => s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m");
function brandSignal(host, domain) {
  if (Object.values(BRANDS).some((official) => official.includes(domain))) return null;
  const sld = domain.split(".")[0] ?? "";
  const names = [sld.replace(/-/g, ""), ...sld.split("-")].filter((n) => n.length >= 4);
  const labels = host.split(/[-.]/);
  for (const brand of Object.keys(BRANDS)) {
    const near = (n) => n !== brand && (levenshtein(n, brand) <= (brand.length >= 8 ? 2 : 1) || unleet(n) === brand);
    if (brand.length >= 5 && names.some(near)) return { reason: "lookalike", brand };
    if (labels.includes(brand) || brand.length >= 5 && host.replace(/[-.]/g, "").includes(brand)) {
      return { reason: "brand_elsewhere", brand };
    }
  }
  return null;
}
function analyze(raw, lists = { blocked: false, allowed: false, feed: false }) {
  const u = parseLink(raw);
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const domain = registrableDomain(host);
  const base = { url: u.toString(), host, domain };
  if (lists.blocked || lists.feed) {
    const reasons2 = [...lists.blocked ? ["blocked"] : [], ...lists.feed ? ["feed"] : []];
    return { ...base, score: 100, verdict: "danger", reasons: reasons2 };
  }
  if (lists.allowed) return { ...base, score: 0, verdict: "clean", reasons: [] };
  const reasons = [];
  let brand;
  if (u.username || u.password || /^[a-z]+:\/\/[^/?#]*@/i.test(raw.trim())) reasons.push("userinfo");
  if (isIp(host)) reasons.push("ip_host");
  if (host.split(".").some((l) => l.startsWith("xn--"))) reasons.push("punycode");
  if (!isIp(host)) {
    const b = brandSignal(host, domain);
    if (b) {
      reasons.push(b.reason);
      brand = b.brand;
    }
  }
  if (SHORTENERS.has(domain) || SHORTENERS.has(host)) reasons.push("shortener");
  if (RISKY_TLDS.has(host.split(".").at(-1) ?? "")) reasons.push("risky_tld");
  if ([...u.searchParams.values()].some((v) => /^(https?:)?\/\//i.test(v))) reasons.push("open_redirect");
  if (!isIp(host) && host.split(".").length > 4) reasons.push("deep_subdomains");
  if ((host.match(/-/g) ?? []).length >= 3) reasons.push("many_hyphens");
  if (LURE.test(host + u.pathname)) reasons.push("lure_words");
  if (u.protocol === "http:") reasons.push("no_tls");
  if (u.port && u.port !== "80" && u.port !== "443") reasons.push("odd_port");
  if (raw.length > 150) reasons.push("long_url");
  const score = Math.min(100, reasons.reduce((s, r) => s + (WEIGHTS[r] ?? 0), 0));
  const verdict = score >= 60 ? "danger" : score >= 25 ? "suspicious" : "clean";
  return { ...base, score, verdict, reasons, ...brand ? { brand } : {} };
}
function parseSha1(raw) {
  const s = String(raw ?? "").trim();
  return /^[0-9a-fA-F]{40}$/.test(s) ? s.toUpperCase() : null;
}
const rangeUrl = (sha1) => `https://api.pwnedpasswords.com/range/${sha1.slice(0, 5).toUpperCase()}`;
const isPrefix = (p) => /^[0-9A-F]{5}$/.test(String(p ?? ""));
function matchRange(body, sha1) {
  const suffix = sha1.slice(5).toUpperCase();
  for (const line of String(body ?? "").split("\n")) {
    const [s, n] = line.trim().split(":");
    if (s === suffix) return Number(n) || 0;
  }
  return 0;
}
const QUIZ = [
  {
    phish: true,
    text: { tr: 'SMS: "PTT: Kargonuz adres eksikli\u011Finden bekliyor. 24 saat i\xE7inde g\xFCncelleyin: ptt-kargo-takip.xyz/odeme"', en: 'SMS: "PTT: your parcel is held, address missing. Update within 24 h: ptt-kargo-takip.xyz/odeme"' },
    why: { tr: `PTT'nin alan ad\u0131 ptt.gov.tr. .xyz uzant\u0131s\u0131, aciliyet bask\u0131s\u0131 ve k\xFC\xE7\xFCk bir "\xF6deme" iste\u011Fi klasik kargo oltalamas\u0131d\u0131r.`, en: `PTT's domain is ptt.gov.tr. A .xyz domain, urgency and a small "fee" are the classic parcel lure.` }
  },
  {
    phish: false,
    text: { tr: 'E-posta: "\u015Eifreniz de\u011Fi\u015Ftirildi. Siz yapmad\u0131ysan\u0131z uygulamay\u0131 a\xE7\u0131p Ayarlar > G\xFCvenlik b\xF6l\xFCm\xFCne gidin." (link yok)', en: `Email: "Your password was changed. If this wasn't you, open the app and go to Settings > Security." (no link)` },
    why: { tr: "Link yok, bilgi istenmiyor, seni kendi uygulamana y\xF6nlendiriyor. Yine de emin de\u011Filsen uygulamay\u0131 kendin a\xE7.", en: "No link, no data asked for, it sends you to your own app. When unsure, open the app yourself." }
  },
  {
    phish: true,
    text: { tr: 'Telegram DM: "Premium hediye kazand\u0131n! Almak i\xE7in telegram-premium-gift.click adresinde telefon numaran\u0131 ve kodu gir."', en: 'Telegram DM: "You won Premium! Enter your phone number and the code at telegram-premium-gift.click."' },
    why: { tr: "Telegram giri\u015F kodunu asla bir siteye yazmazs\u0131n. Bu, hesap ele ge\xE7irme sald\u0131r\u0131s\u0131d\u0131r.", en: "You never type a Telegram login code into a website. This is an account-takeover attack." }
  },
  {
    phish: true,
    text: { tr: 'E-posta: "Microsoft 365 oturumunuz sona erdi" \u2014 link: https://login.microsoftonline.com@secure-auth.top/', en: 'Email: "Your Microsoft 365 session expired" \u2014 link: https://login.microsoftonline.com@secure-auth.top/' },
    why: { tr: '"@" i\u015Faretinden \xF6nceki her \u015Fey kullan\u0131c\u0131 ad\u0131d\u0131r; ger\xE7ek adres secure-auth.top.', en: 'Everything before "@" is a user name; the real host is secure-auth.top.' }
  },
  {
    phish: false,
    text: { tr: 'Banka uygulamas\u0131nda bildirim: "Kart\u0131n\u0131zla 249 TL i\u015Flem yap\u0131ld\u0131." Link yok, bildirim uygulaman\u0131n i\xE7inde.', en: 'Bank app notification: "249 TL was charged to your card." No link, inside the app.' },
    why: { tr: "Resmi uygulaman\u0131n i\xE7inden gelen ve hi\xE7bir \u015Fey istemeyen bir bildirim. \u015E\xFCphelenirsen bankay\u0131 arka y\xFCzdeki numaradan ara.", en: "A notification inside the official app that asks for nothing. If in doubt, call the number on your card." }
  },
  {
    phish: true,
    text: { tr: 'SMS: "e-Devlet: Ad\u0131n\u0131za 3.250 TL vergi iadesi var. Ba\u015Fvuru: turkiye-gov-iade.com"', en: 'SMS: "e-Devlet: a 3,250 TL tax refund is waiting. Apply: turkiye-gov-iade.com"' },
    why: { tr: `e-Devlet yaln\u0131zca turkiye.gov.tr'dir. "\u0130ade" ve "ceza" en \xE7ok kullan\u0131lan yemlerdir.`, en: 'e-Devlet is only turkiye.gov.tr. "Refund" and "fine" are the most used lures.' }
  },
  {
    phish: true,
    text: { tr: 'E-posta: "PayPal hesab\u0131n\u0131z k\u0131s\u0131tland\u0131" \u2014 link: https://paypa1-secure.com/verify', en: 'Email: "Your PayPal account is limited" \u2014 link: https://paypa1-secure.com/verify' },
    why: { tr: '"paypa1": l yerine 1 rakam\u0131. Yaz\u0131m hilesi (typosquatting).', en: '"paypa1": the digit 1 instead of l. Typosquatting.' }
  },
  {
    phish: false,
    text: { tr: 'Hocadan e-posta: "\xD6dev teslim tarihi 17.12; ayr\u0131nt\u0131lar ders sitesinde." Link: keyvanarasteh.github.io', en: 'Email from the lecturer: "Assignment due 17.12; details on the course site." Link: keyvanarasteh.github.io' },
    why: { tr: "Bekledi\u011Fin bir konu, bilinen bir adres, ne \u015Fifre ne \xF6deme istiyor.", en: "An expected topic, a known address, asks for no password and no payment." }
  },
  {
    phish: true,
    text: { tr: 'QR kodlu afi\u015F: "\xDCcretsiz kamp\xFCs Wi-Fi i\xE7in tara" \u2192 a\xE7\u0131lan sayfa \xFCniversite e-posta \u015Fifreni istiyor.', en: 'QR poster: "Scan for free campus Wi-Fi" \u2192 the page asks for your university email password.' },
    why: { tr: "QR oltalamas\u0131 (quishing): adresi g\xF6remezsin. Wi-Fi i\xE7in e-posta \u015Fifresi istenmez.", en: "QR phishing (quishing): you cannot see the address. Wi-Fi never needs your email password." }
  },
  {
    phish: true,
    text: { tr: `WhatsApp: "Anne, numaram de\u011Fi\u015Fti, acil 5.000 TL laz\u0131m, \u015Fu IBAN'a atar m\u0131s\u0131n?"`, en: 'WhatsApp: "Mum, new number, I urgently need 5,000 TL, can you send it to this IBAN?"' },
    why: { tr: "Yeni numara + acil para = sosyal m\xFChendislik. Eski numaray\u0131 arayarak do\u011Frula.", en: "New number + urgent money = social engineering. Verify by calling the old number." }
  }
];
const TIPS = [
  { tr: "Linke t\u0131klamadan \xF6nce \xFCzerine uzun bas ve ger\xE7ek alan ad\u0131n\u0131 oku. \xD6nemli olan sondan bir \xF6nceki k\u0131s\u0131m: giris.garanti.com.tr.evil.xyz asl\u0131nda evil.xyz.", en: "Long-press a link and read the real domain before you tap. What matters is the end: login.garanti.com.tr.evil.xyz is really evil.xyz." },
  { tr: 'Aciliyet bir alarm i\u015Faretidir: "24 saat i\xE7inde", "hesab\u0131n\u0131z kapanacak" gibi ifadeler d\xFC\u015F\xFCnmeni engellemek i\xE7indir.', en: 'Urgency is a red flag: "within 24 hours" and "your account will be closed" are there to stop you thinking.' },
  { tr: "Telegram, WhatsApp veya banka kodunu kimseyle payla\u015Fma; o kodu isteyen ki\u015Fi sald\u0131rgand\u0131r.", en: "Never share a Telegram, WhatsApp or bank code; whoever asks for it is the attacker." },
  { tr: "Ayn\u0131 \u015Fifreyi iki yerde kullanma. Bir s\u0131z\u0131nt\u0131 hepsini a\xE7ar; bir parola y\xF6neticisi kullan.", en: "Do not reuse a password. One breach opens them all; use a password manager." },
  { tr: "\u0130ki ad\u0131ml\u0131 do\u011Frulamay\u0131 a\xE7; m\xFCmk\xFCnse SMS yerine uygulama veya g\xFCvenlik anahtar\u0131 kullan.", en: "Turn on two-step verification; prefer an app or a security key over SMS." },
  { tr: "K\u0131salt\u0131lm\u0131\u015F linkler hedefi gizler. Emin de\u011Filsen /check ile kontrol et; biz linki a\xE7may\u0131z.", en: "Short links hide the destination. When unsure, run /check; we never open the link." },
  { tr: "\u015E\xFCpheli bir mesaj geldi\u011Finde cevap verme; kurumun resmi uygulamas\u0131n\u0131 veya numaras\u0131n\u0131 kendin a\xE7.", en: "When a message looks off, do not reply; open the official app or number yourself." }
];
export {
  BRANDS,
  MAX_URL,
  QUIZ,
  REASONS,
  TIPS,
  analyze,
  extractUrl,
  hostCandidates,
  isPrefix,
  levenshtein,
  matchRange,
  parseHost,
  parseLink,
  parseSha1,
  rangeUrl,
  reasonText,
  registrableDomain
};
