import { escapeHtml, sha256Hex, UserError } from '@workers-lab/engine';
import { analyzeBundle, MAX_FINDINGS_PER_SCAN, summarizeSourceMap, type AnalysisFinding } from './analyzer';
import { validateTargetUrl } from './scope';

export const MAX_BUNDLE_BYTES = 256 * 1024;
export const FETCH_TIMEOUT_MS = 5_000;
export const MAX_REDIRECTS = 2;

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface FetchedResource {
  url: string;
  host: string;
  status: number;
  text: string;
  bytes: number;
  truncated: boolean;
  sourcemapHeader: string | null;
}

export interface ScanResult {
  url: string;
  host: string;
  status: number;
  bytes: number;
  truncated: boolean;
  sha256: string;
  findings: AnalysisFinding[];
  truncatedFindings: boolean;
  secretCount: number;
  xssCount: number;
  sourcemapUrl: string | null;
  sourcemapExposed: boolean;
  maxEntropySeen: number;
}

/** Reads at most `maxBytes` from a Response body without buffering huge payloads. */
export async function readBoundedText(
  res: Response,
  maxBytes = MAX_BUNDLE_BYTES,
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) {
    const raw = await res.text();
    const encoded = new TextEncoder().encode(raw);
    if (encoded.byteLength <= maxBytes) {
      return { text: raw, bytes: encoded.byteLength, truncated: false };
    }
    const sliced = encoded.slice(0, maxBytes);
    return {
      text: new TextDecoder().decode(sliced),
      bytes: sliced.byteLength,
      truncated: true,
    };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.slice(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return {
    text: new TextDecoder().decode(merged),
    bytes: total,
    truncated,
  };
}

/**
 * Passive GET fetch enforcing `redirect: 'manual'` and validating every redirect hop
 * against `isPublicTarget` + scope allow-list before sending the request.
 */
export async function fetchScopedResource(
  rawUrl: string,
  scopeRules: readonly string[],
  fetchImpl: FetchLike = globalThis.fetch,
): Promise<FetchedResource> {
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const { url, host } = validateTargetUrl(currentUrl, scopeRules);
    const res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'user-agent': 'BundleLens/1.0 (passive-audit)' },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      await res.body?.cancel().catch(() => {});
      if (!location) {
        throw new UserError(`Target responded with HTTP ${res.status} redirect without Location header.`);
      }
      if (hop >= MAX_REDIRECTS) {
        throw new UserError(`Too many redirects (max ${MAX_REDIRECTS}).`);
      }
      currentUrl = new URL(location, url).toString();
      continue;
    }

    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new UserError(`Target returned HTTP ${res.status}.`);
    }

    const body = await readBoundedText(res, MAX_BUNDLE_BYTES);
    const sourcemapHeader = res.headers.get('sourcemap') ?? res.headers.get('x-sourcemap');
    return {
      url,
      host,
      status: res.status,
      text: body.text,
      bytes: body.bytes,
      truncated: body.truncated,
      sourcemapHeader,
    };
  }

  throw new UserError(`Too many redirects (max ${MAX_REDIRECTS}).`);
}

/** Fetches an authorized JS bundle passively, hashes it (SHA-256), analyzes secrets/DOM-XSS, and inspects any sourcemap. */
export async function scanBundleUrl(
  rawUrl: string,
  scopeRules: readonly string[],
  fetchImpl: FetchLike = globalThis.fetch,
): Promise<ScanResult> {
  const fetched = await fetchScopedResource(rawUrl, scopeRules, fetchImpl);
  const sha256 = await sha256Hex(fetched.text);
  const analysis = analyzeBundle(fetched.text, fetched.url, fetched.sourcemapHeader);

  const findings = [...analysis.findings];
  let truncatedFindings = analysis.truncatedFindings;
  let sourcemapUrl: string | null = null;
  let sourcemapExposed = false;

  const pushExtra = (f: AnalysisFinding) => {
    if (findings.length >= MAX_FINDINGS_PER_SCAN) {
      findings[findings.length - 1] = f;
      truncatedFindings = true;
    } else {
      findings.push(f);
    }
  };

  if (analysis.sourcemapRef) {
    if (analysis.sourcemapRef.isInlineDataUri) {
      sourcemapUrl = 'inline:data-uri';
      sourcemapExposed = true;
      pushExtra({
        category: 'sourcemap',
        ruleId: 'sourcemap_inline',
        severity: 'medium',
        lineNo: 0,
        maskedPreview: 'Inline data: sourceMappingURL embedded in bundle',
      });
    } else if (analysis.sourcemapRef.resolvedUrl) {
      const candidateUrl = analysis.sourcemapRef.resolvedUrl;
      sourcemapUrl = candidateUrl;
      try {
        validateTargetUrl(candidateUrl, scopeRules);
        const mapRes = await fetchScopedResource(candidateUrl, scopeRules, fetchImpl);
        const summary = summarizeSourceMap(mapRes.text);
        if (summary) {
          sourcemapExposed = true;
          sourcemapUrl = mapRes.url;
          const samples = summary.sampleSources.length ? ` [${summary.sampleSources.join(', ')}]` : '';
          pushExtra({
            category: 'sourcemap',
            ruleId: 'sourcemap_exposed',
            severity: summary.hasSourcesContent ? 'high' : 'medium',
            lineNo: 0,
            maskedPreview: escapeHtml(
              `v${summary.version}, ${summary.sourceCount} sources, sourcesContent=${summary.hasSourcesContent ? 'yes' : 'no'}${samples}`,
            ),
          });
        }
      } catch (err) {
        if (err instanceof UserError && /allow-list|SSRF|credentials|http\(s\)/i.test(err.message)) {
          pushExtra({
            category: 'sourcemap',
            ruleId: 'sourcemap_blocked',
            severity: 'info',
            lineNo: 0,
            maskedPreview: escapeHtml(`Blocked external sourcemap: ${candidateUrl.slice(0, 120)}`),
          });
        }
      }
    }
  }

  return {
    url: fetched.url,
    host: fetched.host,
    status: fetched.status,
    bytes: fetched.bytes,
    truncated: fetched.truncated,
    sha256,
    findings,
    truncatedFindings,
    secretCount: analysis.secretCount,
    xssCount: analysis.xssCount,
    sourcemapUrl,
    sourcemapExposed,
    maxEntropySeen: analysis.maxEntropySeen,
  };
}
