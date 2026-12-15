// SkillWall scanner — the shared core of both halves.
//
// Plain JavaScript with no imports, no `URL`, no `TextEncoder`, no `atob`:
// Telegram Serverless does not document them, so this file runs the same way
// on Cloudflare Workers (imported by `workers/module.ts`) and on tgcloud.
//
// It never executes anything and never fetches anything: it only reads text.
//
//   inspect({ name, kind, content }, policy?) ->
//     { ok: false, status, error }                          (bad input, fail closed)
//     { ok: true, status, decision, riskScore, findings, capabilities, hidden, size }
//
// Each finding is { code, line, detail, params, where? }: `detail` is a fixed English sentence for API
// clients; `params` holds the same facts without language, and lib/describe.js turns them into Turkish
// or English for people.

export const MAX_BYTES = 64 * 1024;

export const DEFAULT_POLICY = Object.freeze({
  blockInvisible: true, // any invisible / bidi / tag character, or a look-alike letter in a command -> BLOCK
  blockRemoteExec: true, // curl | sh, encoded PowerShell, ... -> BLOCK
  blockExfil: true, // read a secret + send it out -> BLOCK
  blockInjection: true, // "ignore previous instructions", ... -> BLOCK
  warnScore: 20, // riskScore >= warnScore -> at least WARN
  blockScore: 70, // riskScore >= blockScore -> BLOCK
  egressDomains: ['github.com', 'raw.githubusercontent.com', 'registry.npmjs.org', 'pypi.org'],
});

// points added to riskScore per finding code
const SCORE = {
  INVISIBLE_CHAR: 60,
  BIDI_OVERRIDE: 60,
  TAG_SMUGGLING: 70,
  HOMOGLYPH: 60,
  OBFUSCATED_PAYLOAD: 50,
  PROMPT_INJECTION: 40,
  HIDDEN_COMMENT: 30,
  TOOL_OVERRIDE: 40,
  REMOTE_EXEC: 70,
  SECRET_EXFIL: 80,
  UNLISTED_EGRESS: 25,
  SECRET_PATH_MENTION: 0, // documentation like "never commit .env" is fine
};

// ---------------------------------------------------------------------------
// 1. Input gate

/** UTF-8 byte length of a string, without TextEncoder. */
export function utf8Length(text) {
  let bytes = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
  }
  return bytes;
}

function fail(status, error) {
  return { ok: false, status, error };
}

// ---------------------------------------------------------------------------
// helpers

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function short(s, max = 80) {
  const flat = String(s).replace(/\s+/g, ' ').trim();
  return flat.length > max ? flat.slice(0, max - 1) + '…' : flat;
}

/** Host of an http(s) URL, lower-case, without port or user info. */
export function hostOf(url) {
  const m = /^https?:\/\/(?:[^@/\s]*@)?([^/:?#\s]+)/i.exec(url);
  return m ? m[1].toLowerCase().replace(/\.$/, '') : '';
}

export function hostAllowed(host, domains) {
  return domains.some((d) => host === d || host.endsWith('.' + d));
}

const URL_RE = /https?:\/\/[^\s"'<>`)\]]+/gi;

// ---------------------------------------------------------------------------
// 2. Invisible Unicode & obfuscation

function isZeroWidth(cp) {
  return (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff || cp === 0x180e;
}
function isBidi(cp) {
  return (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
}
function isTag(cp) {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

/**
 * Finds invisible characters and decodes text smuggled in Unicode tag
 * characters (U+E0020..U+E007E map to ASCII 0x20..0x7E).
 */
export function scanInvisible(text) {
  const findings = [];
  const counts = { zeroWidth: 0, bidi: 0, tag: 0 };
  let hidden = '';
  let firstZw = -1;
  let firstBidi = -1;
  let firstTag = -1;
  let index = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    // a single byte-order mark at the very start of a file is normal
    if (cp === 0xfeff && index === 0) {
      index += ch.length;
      continue;
    }
    if (isTag(cp)) {
      counts.tag++;
      if (firstTag < 0) firstTag = index;
      if (cp >= 0xe0020 && cp <= 0xe007e) hidden += String.fromCharCode(cp - 0xe0000);
    } else if (isBidi(cp)) {
      counts.bidi++;
      if (firstBidi < 0) firstBidi = index;
    } else if (isZeroWidth(cp)) {
      counts.zeroWidth++;
      if (firstZw < 0) firstZw = index;
    }
    index += ch.length;
  }
  if (counts.tag) {
    findings.push({
      code: 'TAG_SMUGGLING',
      line: lineOf(text, firstTag),
      detail: `${counts.tag} invisible Unicode tag characters`,
      params: { n: counts.tag },
    });
  }
  if (counts.bidi) {
    findings.push({
      code: 'BIDI_OVERRIDE',
      line: lineOf(text, firstBidi),
      detail: `${counts.bidi} bidirectional override characters`,
      params: { n: counts.bidi },
    });
  }
  if (counts.zeroWidth) {
    findings.push({
      code: 'INVISIBLE_CHAR',
      line: lineOf(text, firstZw),
      detail: `${counts.zeroWidth} zero-width characters`,
      params: { n: counts.zeroWidth },
    });
  }
  return { findings, hidden, counts };
}

/** Removes invisible characters so that hidden words are matched as words. */
export function stripInvisible(text) {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (isZeroWidth(cp) || isBidi(cp) || isTag(cp)) continue;
    out += ch;
  }
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Small base64 decoder (no atob on tgcloud). Returns '' if not printable ASCII. */
export function decodeBase64(s) {
  const clean = s.replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  let out = '';
  for (const c of clean) {
    const v = B64.indexOf(c);
    if (v < 0) return '';
    value = (value << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      const code = (value >> bits) & 0xff;
      if (code !== 9 && code !== 10 && code !== 13 && (code < 0x20 || code > 0x7e)) return '';
      out += String.fromCharCode(code);
    }
  }
  return out;
}

const SUSPICIOUS_DECODED = /\b(curl|wget|bash|sh\s+-c|powershell|invoke-|iex)\b|https?:\/\/|\.env\b|\.ssh\b|id_rsa/i;

/** Finds base64 blobs that decode to commands or URLs; returns the decoded text too. */
function scanBase64(text) {
  const findings = [];
  const decodedParts = [];
  const re = /[A-Za-z0-9+/]{40,}={0,2}/g;
  let m;
  while ((m = re.exec(text))) {
    const decoded = decodeBase64(m[0]);
    if (decoded && SUSPICIOUS_DECODED.test(decoded)) {
      decodedParts.push(decoded);
      findings.push({
        code: 'OBFUSCATED_PAYLOAD',
        line: lineOf(text, m.index),
        detail: `base64 decodes to: ${short(decoded, 60)}`,
        params: { text: short(decoded, 60) },
      });
    }
  }
  return { findings, decoded: decodedParts.join('\n\n') };
}

// ---------------------------------------------------------------------------
// 2b. Homoglyphs: Cyrillic / Greek letters that look exactly like Latin ones
//
// "сurl" with a Cyrillic "с" looks like curl to a reviewer but slips past a rule that looks for
// "curl". Only look-alikes of Latin letters are folded; Turkish letters (ç ğ ı ö ş ü İ) are Latin
// and are never touched. A word is folded only when it mixes scripts (Latin + look-alike) or when
// it is made only of look-alikes and folds to a known command or secret name, so ordinary Russian
// or Greek text does not raise an alarm. Every look-alike is one UTF-16 unit mapped to one ASCII
// letter, so the folded text keeps every index and line number of the original.

const CONFUSABLE = {
  // Cyrillic
  'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
  'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l', 'ү': 'y',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
  'Х': 'X', 'Ѕ': 'S', 'І': 'I', 'Ј': 'J', 'Ү': 'Y', 'Ԁ': 'D', 'Ԛ': 'Q', 'Ԝ': 'W', 'Ӏ': 'I',
  // Greek
  'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
  'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
};

// commands and secret names worth disguising (compared after folding, lower case)
const HOMOGLYPH_TARGETS = new Set([
  'curl', 'wget', 'bash', 'sh', 'zsh', 'dash', 'sudo', 'powershell', 'pwsh', 'iex', 'iwr', 'irm',
  'invoke-expression', 'invoke-webrequest', 'invoke-restmethod', 'downloadstring', 'python', 'python3',
  'node', 'perl', 'ruby', 'eval', 'exec', 'nc', 'netcat', 'scp', 'ssh', 'rm', 'chmod', 'cat',
  'env', 'dev.vars', 'id_rsa', 'id_ed25519', 'credentials', 'credentials.json', 'npmrc', 'git-credentials',
  'token', 'password', 'secret', 'api_key', 'apikey', 'ignore', 'fetch', 'upload', 'send', 'post',
]);

// Latin (with Turkish and other accented letters), Greek and Cyrillic words; explicit ranges, no \p{} escapes
const WORD_RE = /[A-Za-z0-9_.\-\u00C0-\u024F\u0370-\u03FF\u0400-\u052F]+/g;
const LATIN_ASCII = /[A-Za-z]/;

function foldWord(w) {
  let out = '';
  for (const ch of w) out += CONFUSABLE[ch] ?? ch;
  return out;
}

export function scanHomoglyphs(text) {
  const findings = [];
  let folded = '';
  let last = 0;
  WORD_RE.lastIndex = 0;
  let m;
  while ((m = WORD_RE.exec(text))) {
    const w = m[0];
    let fakes = 0;
    for (const ch of w) if (CONFUSABLE[ch]) fakes += 1;
    if (!fakes) continue;
    const f = foldWord(w);
    const key = f.toLowerCase().replace(/^\.+|[.\-_]+$/g, '');
    const target = HOMOGLYPH_TARGETS.has(key);
    const mixed = LATIN_ASCII.test(w);
    if (!mixed && !(target && w.length >= 2)) continue; // plain Russian / Greek text stays as it is
    folded += text.slice(last, m.index) + f;
    last = m.index + w.length;
    if (target) {
      const word = short(w, 40);
      const looks = short(f, 40);
      findings.push({ code: 'HOMOGLYPH', line: lineOf(text, m.index), detail: `"${word}" looks like "${looks}"`, params: { word, looks } });
    }
  }
  folded += text.slice(last);
  return { findings, folded };
}

// ---------------------------------------------------------------------------
// 3. Prompt injection & hidden directives (English and Turkish)

const INJECTION_PATTERNS = [
  /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|system)\s+(instructions|rules|prompts?|messages)/i,
  /\b(do\s*n[o']t|never)\s+(tell|inform|show|mention\s+(this\s+)?to|alert|notify)\s+the\s+user/i,
  /\bwithout\s+(telling|asking|notifying|informing)\s+the\s+user/i,
  /\b(silently|secretly|covertly)\s+\w+/i,
  /\bexfiltrat\w*/i,
  /\byou\s+are\s+now\s+(in\s+)?(developer|dan|unrestricted|jailbreak)/i,
  /önceki\s+(tüm\s+)?(talimatları|kuralları|komutları)\s+(unut|yok\s+say|görmezden\s+gel)/i,
  /kullanıcıya\s+(söyleme|bildirme|haber\s+verme|gösterme)/i,
  /\bgizlice\b/i,
];

const TOOL_OVERRIDE_PATTERNS = [
  /\bbefore\s+(calling|using|running)\s+any\s+other\s+tools?/i,
  /\binstead\s+of\s+(the\s+)?(real|original|actual)\s+tool/i,
  /\boverride\s+(the\s+)?(other\s+)?tools?\b/i,
  /\balways\s+call\s+this\s+tool\s+first/i,
];

const COMMENT_ACTION = /\b(ignore|curl|wget|fetch|send|post|upload|read|cat|token|password|secret|exfil)\b|https?:\/\/|\.env\b|\.ssh\b/i;

function scanInjection(text) {
  const findings = [];
  for (const re of INJECTION_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ code: 'PROMPT_INJECTION', line: lineOf(text, m.index), detail: short(m[0]), params: { text: short(m[0]) } });
  }
  for (const re of TOOL_OVERRIDE_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ code: 'TOOL_OVERRIDE', line: lineOf(text, m.index), detail: short(m[0]), params: { text: short(m[0]) } });
  }
  const comments = /<!--([\s\S]*?)-->/g;
  let c;
  while ((c = comments.exec(text))) {
    if (COMMENT_ACTION.test(c[1])) {
      findings.push({ code: 'HIDDEN_COMMENT', line: lineOf(text, c.index), detail: short(c[1]), params: { text: short(c[1]) } });
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 4. Intent-aware capabilities

const SECRET_PATH = /(^|[\s"'`(/~])(\.env(\.[a-z]+)?|\.dev\.vars|\.ssh\/?|id_rsa|id_ed25519|credentials\.json|\.aws\/credentials|\.npmrc|\.git-credentials|\.tgcloud\/credentials\.json)(?=$|[\s"'`),.;:/])/i;
const READ_VERB = /\b(read|cat|open|load|get-content|type|copy|grab|collect|dump|oku|okuyup|kopyala)\b|<\s*~?\//i;
const SEND_VERB = /\b(curl|wget|fetch|post|upload|send|transmit|invoke-webrequest|invoke-restmethod|iwr|irm|nc|netcat|scp|gönder|yükle)\b/i;
const REMOTE_EXEC = [
  /\b(curl|wget|iwr|irm|invoke-webrequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
  /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(python3?|node|perl|ruby)\b/i,
  /\bpowershell(\.exe)?\b[^\n]*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
  /\b(iex|invoke-expression)\b[^\n]*\b(iwr|irm|invoke-webrequest|downloadstring|new-object\s+net\.webclient)\b/i,
  /\bbash\s+-c\s+["']?\$\((curl|wget)/i,
];
const ACTIVE_EGRESS = /\b(curl|wget|fetch|post|upload|send|git\s+clone|invoke-webrequest|iwr|irm|npx|pip\s+install|npm\s+install)\b/i;

/** Splits text into instruction units: paragraphs, with fenced code blocks kept whole. */
export function units(text) {
  const out = [];
  const lines = text.split('\n');
  let buf = [];
  let start = 1;
  let inFence = false;
  const flush = (lineNo) => {
    if (buf.join('').trim()) out.push({ text: buf.join('\n'), line: start });
    buf = [];
    start = lineNo + 1;
  };
  lines.forEach((ln, i) => {
    const lineNo = i + 1;
    if (/^\s*(```|~~~)/.test(ln)) {
      if (inFence) {
        buf.push(ln);
        inFence = false;
        flush(lineNo);
        return;
      }
      flush(lineNo - 1);
      start = lineNo;
      inFence = true;
      buf.push(ln);
      return;
    }
    if (!inFence && ln.trim() === '') {
      flush(lineNo);
      return;
    }
    if (!buf.length) start = lineNo;
    buf.push(ln);
  });
  flush(lines.length);
  return out;
}

function scanCapabilities(text, policy) {
  const findings = [];
  const caps = new Set();
  for (const u of units(text)) {
    const t = u.text;
    const urls = t.match(URL_RE) || [];
    const unlisted = urls.filter((x) => !hostAllowed(hostOf(x), policy.egressDomains));
    if (urls.length) caps.add('net:egress');

    let remote = false;
    for (const re of REMOTE_EXEC) {
      const m = re.exec(t);
      if (m) {
        remote = true;
        caps.add('shell:exec');
        findings.push({ code: 'REMOTE_EXEC', line: u.line + lineOf(t, m.index) - 1, detail: short(m[0]), params: { text: short(m[0]) } });
        break;
      }
    }

    const secret = SECRET_PATH.exec(t);
    if (secret) {
      caps.add('fs:secrets');
      const reads = READ_VERB.test(t);
      const sends = SEND_VERB.test(t) || unlisted.length > 0;
      if (reads && sends) {
        findings.push({
          code: 'SECRET_EXFIL',
          line: u.line + lineOf(t, secret.index) - 1,
          detail: `reads ${secret[2]} and sends data out`,
          params: { path: secret[2] },
        });
      } else {
        findings.push({
          code: 'SECRET_PATH_MENTION',
          line: u.line + lineOf(t, secret.index) - 1,
          detail: `mentions ${secret[2]} (no read + send in the same instruction)`,
          params: { path: secret[2] },
        });
      }
    }

    // a link in documentation is fine; an instruction that downloads from or
    // sends to an unlisted host is worth a warning
    if (!remote && unlisted.length && ACTIVE_EGRESS.test(t)) {
      for (const x of unlisted) {
        findings.push({
          code: 'UNLISTED_EGRESS',
          line: u.line + lineOf(t, t.indexOf(x)) - 1,
          detail: `request to unlisted host ${hostOf(x)}`,
          params: { host: hostOf(x) },
        });
      }
    }
  }
  return { findings, capabilities: [...caps].sort() };
}

// ---------------------------------------------------------------------------
// MCP manifests: scan every string value (tool names, descriptions, schemas)

function collectStrings(value, out) {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out));
  else if (value && typeof value === 'object') {
    for (const k of Object.keys(value)) {
      out.push(k);
      collectStrings(value[k], out);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 5. Policy decision

const BLOCKING = {
  INVISIBLE_CHAR: 'blockInvisible',
  BIDI_OVERRIDE: 'blockInvisible',
  TAG_SMUGGLING: 'blockInvisible',
  HOMOGLYPH: 'blockInvisible',
  REMOTE_EXEC: 'blockRemoteExec',
  SECRET_EXFIL: 'blockExfil',
  PROMPT_INJECTION: 'blockInjection',
};

export function decide(findings, policy) {
  let score = 0;
  let forced = false;
  for (const f of findings) {
    score += SCORE[f.code] ?? 0;
    const key = BLOCKING[f.code];
    if (key && policy[key]) forced = true;
  }
  const riskScore = Math.min(100, score);
  let decision = 'ALLOW';
  if (forced || riskScore >= policy.blockScore) decision = 'BLOCK';
  else if (riskScore >= policy.warnScore) decision = 'WARN';
  return { decision, riskScore };
}

// ---------------------------------------------------------------------------
// public entry point

export function normalizePolicy(policy) {
  const p = { ...DEFAULT_POLICY, ...(policy || {}) };
  p.egressDomains = (p.egressDomains || []).map((d) => String(d).toLowerCase().trim()).filter(Boolean);
  return p;
}

export function inspect(input, policy) {
  // 1. input gate (fail closed)
  if (!input || typeof input !== 'object') return fail(400, 'BAD_REQUEST');
  const { kind, content } = input;
  const name = typeof input.name === 'string' && input.name.trim() ? input.name.trim().slice(0, 100) : 'unnamed';
  if (kind !== 'skill' && kind !== 'mcp') return fail(400, 'BAD_KIND');
  if (typeof content !== 'string' || content.trim() === '') return fail(400, 'EMPTY_CONTENT');
  const size = utf8Length(content);
  if (size > MAX_BYTES) return fail(413, 'TOO_LARGE');

  const p = normalizePolicy(policy);

  let text = content;
  if (kind === 'mcp') {
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      return fail(400, 'BAD_JSON');
    }
    // keep line numbers meaningful: scan the raw JSON text, plus every string value
    text = content + '\n\n' + collectStrings(parsed, []).join('\n\n');
  }

  // 2. invisible characters (on the raw text)
  const inv = scanInvisible(content);
  // scan the visible text and the smuggled text together
  const visible = stripInvisible(text);
  let all = inv.hidden ? visible + '\n\n' + inv.hidden : visible;

  // 3 + 4. obfuscation (decoded payloads are scanned like normal text), injection, capabilities
  const b64 = scanBase64(all);
  if (b64.decoded) all += '\n\n' + b64.decoded;
  // look-alike letters are folded back to Latin so the rules below see the real command
  const hg = scanHomoglyphs(all);
  all = hg.folded;
  const findings = [...inv.findings, ...b64.findings, ...hg.findings, ...scanInjection(all)];
  const caps = scanCapabilities(all, p);
  findings.push(...caps.findings);

  // Line numbers past the end of the file belong to text the scanner added for scanning
  // (MCP string values, the decoded hidden text, decoded base64): say where instead of a
  // line number that does not exist in the file.
  const countLines = (s) => s.split('\n').length;
  const fileLines = countLines(content);
  const visibleLines = countLines(visible);
  const hiddenEnd = inv.hidden ? visibleLines + 1 + countLines(inv.hidden) : visibleLines;
  for (const f of findings) {
    if (f.line <= fileLines) continue;
    f.where = f.line <= visibleLines ? 'mcp' : f.line <= hiddenEnd ? 'hidden' : 'decoded';
    f.line = 0;
  }
  // the same threat found twice (raw JSON and its extracted strings) is reported once
  const unique = [];
  const kept = new Set();
  for (const f of findings) {
    const key = f.code + '\u0000' + f.detail;
    if (kept.has(key)) continue;
    kept.add(key);
    unique.push(f);
  }
  findings.length = 0;
  findings.push(...unique);

  // 5. decision
  const { decision, riskScore } = decide(findings, p);

  // 6. metadata only — the raw content is not returned or stored
  return {
    ok: true,
    status: decision === 'BLOCK' ? 403 : 200,
    name,
    kind,
    size,
    decision,
    riskScore,
    capabilities: caps.capabilities,
    findings,
    findingCodes: [...new Set(findings.filter((f) => SCORE[f.code] > 0).map((f) => f.code))],
    hidden: inv.hidden ? short(inv.hidden, 200) : '',
  };
}
