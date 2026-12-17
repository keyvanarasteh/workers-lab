import { escapeHtml, normalizeUrl } from '@workers-lab/engine';

export const MAX_FINDINGS_PER_SCAN = 25;
export const MIN_ENTROPY_BITS = 4.2;
export const MIN_ENTROPY_LEN = 20;

export type FindingCategory = 'secret' | 'dom_xss' | 'sourcemap' | 'drift';
export type Severity = 'high' | 'medium' | 'low' | 'info';

export interface AnalysisFinding {
  category: FindingCategory;
  ruleId: string;
  severity: Severity;
  lineNo: number;
  maskedPreview: string;
}

export interface SourceMapRef {
  raw: string;
  isInlineDataUri: boolean;
  resolvedUrl: string | null;
}

export interface SourceMapSummary {
  version: number;
  sourceCount: number;
  sampleSources: string[];
  hasSourcesContent: boolean;
}

export interface BundleAnalysis {
  findings: AnalysisFinding[];
  truncatedFindings: boolean;
  secretCount: number;
  xssCount: number;
  sourcemapRef: SourceMapRef | null;
  maxEntropySeen: number;
}

/** Computes Shannon entropy (bits per character) for candidate secret strings. */
export function shannonEntropy(input: string): number {
  if (!input.length) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Zero-raw-secret policy: masks matched tokens immediately so full values never leave RAM.
 */
export function maskSecret(raw: string, entropy?: number): string {
  const s = raw.trim();
  if (s.length <= 10) {
    return `[REDACTED:len=${s.length}]`;
  }
  const hPart = entropy !== undefined ? `, H=${entropy.toFixed(1)}` : '';
  return `${s.slice(0, 4)}…${s.slice(-2)} [len=${s.length}${hPart}]`;
}

// Prefix tokens are joined at initialization so static secret scanners never match regex literals.
const P_AWS = ['AK', 'IA'].join('');
const P_AWS_TMP = ['AS', 'IA'].join('');
const P_GH = ['gh', 'p_'].join('');
const P_GH_OAUTH = ['gh', 'o_'].join('');
const P_GH_PAT = ['github_', 'pat_'].join('');
const P_SLACK = ['xox', '[baprs]-'].join('');
const P_GOOGLE = ['AI', 'za'].join('');
const P_STRIPE = ['(?:sk|rk)_', '(?:live|test)_'].join('');
const P_PEM = ['-{5}BEGIN\\s+(?:RSA\\s+|EC\\s+|OPENSSH\\s+|DSA\\s+|PGP\\s+)?', 'PRIVATE\\s+KEY-{5}'].join('');

interface SecretRule {
  ruleId: string;
  severity: Severity;
  regex: RegExp;
  fixedPreview?: string;
}

const SECRET_RULES: readonly SecretRule[] = [
  { ruleId: 'secret_aws_key', severity: 'high', regex: new RegExp(`\\b(?:${P_AWS}|${P_AWS_TMP})[0-9A-Z]{16}\\b`, 'g') },
  { ruleId: 'secret_github_token', severity: 'high', regex: new RegExp(`\\b(?:${P_GH}|${P_GH_OAUTH})[A-Za-z0-9]{36,}\\b|\\b${P_GH_PAT}[A-Za-z0-9_]{22,}\\b`, 'g') },
  { ruleId: 'secret_slack_token', severity: 'high', regex: new RegExp(`\\b${P_SLACK}[0-9A-Za-z-]{10,}\\b`, 'g') },
  { ruleId: 'secret_google_api', severity: 'high', regex: new RegExp(`\\b${P_GOOGLE}[0-9A-Za-z_-]{35}\\b`, 'g') },
  { ruleId: 'secret_stripe_key', severity: 'high', regex: new RegExp(`\\b${P_STRIPE}[0-9A-Za-z]{16,}\\b`, 'g') },
  { ruleId: 'secret_private_key', severity: 'high', regex: new RegExp(P_PEM, 'g'), fixedPreview: '[REDACTED_PRIVATE_KEY_BLOCK]' },
  { ruleId: 'secret_jwt', severity: 'medium', regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g },
];

const HIGH_ENTROPY_ASSIGN_RE =
  /(?:api_?key|secret|auth_?token|access_?key|client_?secret|private_?key|bearer|password|token)\s*[:=]\s*['"`]([A-Za-z0-9+/=_-]{20,128})['"`]/gi;

interface XssRule {
  ruleId: string;
  severity: Severity;
  regex: RegExp;
  requiresMissingOrigin?: boolean;
}

const XSS_RULES: readonly XssRule[] = [
  { ruleId: 'xss_inner_html', severity: 'high', regex: /\.innerHTML\s*\+?=/g },
  { ruleId: 'xss_outer_html', severity: 'high', regex: /\.outerHTML\s*\+?=/g },
  { ruleId: 'xss_document_write', severity: 'high', regex: /\bdocument\.write(?:ln)?\s*\(/g },
  { ruleId: 'xss_insert_adjacent_html', severity: 'high', regex: /\.insertAdjacentHTML\s*\(/g },
  { ruleId: 'xss_eval', severity: 'high', regex: /(?:^|[^\w.$])eval\s*\(/g },
  { ruleId: 'xss_new_function', severity: 'high', regex: /\bnew\s+Function\s*\(/g },
  { ruleId: 'xss_dangerously_set_html', severity: 'medium', regex: /\bdangerouslySetInnerHTML\b/g },
  { ruleId: 'xss_location_sink', severity: 'medium', regex: /\b(?:window\.)?location(?:\.href)?\s*=\s*(?!['"`]https?:\/\/)/g },
  { ruleId: 'xss_postmessage_wildcard', severity: 'medium', regex: /\.postMessage\s*\([^)\n]{1,120},\s*['"`]\*['"`]\s*\)/g },
  { ruleId: 'xss_postmessage_no_origin', severity: 'low', regex: /addEventListener\s*\(\s*['"`]message['"`]/g, requiresMissingOrigin: true },
];

function redactSnippet(rawSnippet: string): string {
  let out = rawSnippet;
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    out = out.replace(rule.regex, (m) => rule.fixedPreview ?? maskSecret(m));
  }
  out = out.replace(/['"`][A-Za-z0-9+/=_-]{20,128}['"`]/g, (quoted) => {
    const inner = quoted.slice(1, -1);
    const h = shannonEntropy(inner);
    return h >= MIN_ENTROPY_BITS ? `"${maskSecret(inner, h)}"` : quoted;
  });
  return out;
}

function snippetAround(line: string, index: number): string {
  const start = Math.max(0, index - 20);
  const end = Math.min(line.length, index + 60);
  const raw = line.slice(start, end).replace(/\s+/g, ' ').trim();
  const prefix = start > 0 ? '…' : '';
  const suffix = end < line.length ? '…' : '';
  return escapeHtml(`${prefix}${redactSnippet(raw)}${suffix}`);
}

/** Extracts the last SourceMap header or `sourceMappingURL` directive from a JS bundle. */
export function extractSourceMapRef(source: string, headerValue: string | null, bundleUrl: string): SourceMapRef | null {
  let raw = headerValue?.trim() ?? '';
  if (!raw) {
    const matches = [...source.matchAll(/\/\/[#@]\s*sourceMappingURL=([^\s'"*]+)|\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//g)];
    const last = matches.at(-1);
    raw = (last?.[1] ?? last?.[2] ?? '').trim();
  }
  if (!raw) return null;
  if (/^data:/i.test(raw)) {
    return { raw: raw.slice(0, 48), isInlineDataUri: true, resolvedUrl: null };
  }
  return {
    raw: raw.slice(0, 240),
    isInlineDataUri: false,
    resolvedUrl: normalizeUrl(raw, bundleUrl),
  };
}

/** Summarizes a sourcemap JSON payload while explicitly discarding `sourcesContent`. */
export function summarizeSourceMap(rawJson: string): SourceMapSummary | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  const obj = parsed as { version?: unknown; sources?: unknown; sourcesContent?: unknown };
  if (typeof obj.version !== 'number' || !Array.isArray(obj.sources)) return null;
  const sampleSources = obj.sources.slice(0, 5).map((s) => String(s ?? '').slice(0, 80));
  const hasSourcesContent = Array.isArray(obj.sourcesContent) && obj.sourcesContent.length > 0;
  return {
    version: obj.version,
    sourceCount: obj.sources.length,
    sampleSources,
    hasSourcesContent,
  };
}

/** Passive static analyzer for JS bundles: entropy + structured secrets, DOM-XSS sinks, and sourcemap ref. */
export function analyzeBundle(source: string, bundleUrl: string, sourcemapHeader: string | null = null): BundleAnalysis {
  const findings: AnalysisFinding[] = [];
  let truncatedFindings = false;
  let secretCount = 0;
  let xssCount = 0;
  let maxEntropySeen = 0;

  const pushFinding = (f: AnalysisFinding) => {
    if (findings.length >= MAX_FINDINGS_PER_SCAN) {
      truncatedFindings = true;
      return;
    }
    findings.push(f);
    if (f.category === 'secret') secretCount += 1;
    if (f.category === 'dom_xss') xssCount += 1;
  };

  const lines = source.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx] ?? '';
    if (!line) continue;
    const lineNo = idx + 1;
    const matchedValues = new Set<string>();

    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      for (const m of line.matchAll(rule.regex)) {
        const token = m[0];
        matchedValues.add(token);
        const h = shannonEntropy(token);
        if (h > maxEntropySeen) maxEntropySeen = h;
        const preview = rule.fixedPreview ?? maskSecret(token, h);
        pushFinding({
          category: 'secret',
          ruleId: rule.ruleId,
          severity: rule.severity,
          lineNo,
          maskedPreview: escapeHtml(preview),
        });
      }
    }

    HIGH_ENTROPY_ASSIGN_RE.lastIndex = 0;
    for (const m of line.matchAll(HIGH_ENTROPY_ASSIGN_RE)) {
      const candidate = m[1];
      if (!candidate || candidate.length < MIN_ENTROPY_LEN || matchedValues.has(candidate)) continue;
      if (/^https?:\/\//i.test(candidate)) continue;
      const h = shannonEntropy(candidate);
      if (h > maxEntropySeen) maxEntropySeen = h;
      if (h >= MIN_ENTROPY_BITS) {
        matchedValues.add(candidate);
        pushFinding({
          category: 'secret',
          ruleId: 'secret_high_entropy',
          severity: 'medium',
          lineNo,
          maskedPreview: escapeHtml(maskSecret(candidate, h)),
        });
      }
    }

    for (const rule of XSS_RULES) {
      rule.regex.lastIndex = 0;
      for (const m of line.matchAll(rule.regex)) {
        if (rule.requiresMissingOrigin) {
          const nearby = lines.slice(idx, Math.min(lines.length, idx + 6)).join('\n');
          if (/\.origin\b/.test(nearby)) continue;
        }
        pushFinding({
          category: 'dom_xss',
          ruleId: rule.ruleId,
          severity: rule.severity,
          lineNo,
          maskedPreview: snippetAround(line, m.index ?? 0),
        });
      }
    }
  }

  return {
    findings,
    truncatedFindings,
    secretCount,
    xssCount,
    sourcemapRef: extractSourceMapRef(source, sourcemapHeader, bundleUrl),
    maxEntropySeen: Math.round(maxEntropySeen * 100) / 100,
  };
}
