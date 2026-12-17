// AuthDiff verdict engine (pure, no I/O). The Telegram Serverless copy (tgcloud/tgcloud/lib/diff.js) must give
// the same verdicts; tgcloud/tests/fixtures/cases.json is run against both.
import type { AuthDiffBatch, BatchRecord, HttpMethod } from './batch';

export type Verdict =
  | 'BOLA_CONFIRMED' | 'BOLA_LIKELY' | 'BFLA' | 'FIELD_LEAK' | 'VERB_BYPASS'
  | 'ENFORCED' | 'PUBLIC' | 'BASELINE' | 'INCONCLUSIVE';
export type FindingVerdict = 'BOLA_CONFIRMED' | 'BOLA_LIKELY' | 'BFLA' | 'FIELD_LEAK' | 'VERB_BYPASS';
export type Severity = 'high' | 'medium';

export interface DiffCell { path_template: string; req: string; method: HttpMethod; role: string; verdict: Verdict }
export interface FindingEvidence {
  status: number;
  body_len: number;
  baseline_status: number | null;
  baseline_len: number | null;
  jaccard: number | null;
  hash_match: boolean;
  denied_hint: boolean;
  base_status?: number;
  probe_method?: string;
  probe_status?: number;
}
export interface DiffFinding {
  verdict: FindingVerdict;
  severity: Severity;
  owasp: string;
  req: string;
  method: HttpMethod;
  path_template: string;
  role: string;
  owner_role: string | null;
  evidence: FindingEvidence;
}
export type VerdictCounts = Record<Verdict, number>;
export interface DiffResult { cells: DiffCell[]; findings: DiffFinding[]; counts: VerdictCounts }
type Judgement = { verdict: Verdict; severity?: Severity };
type Status = Pick<BatchRecord, 'status' | 'denied_hint'>;

const PROBE_SUFFIXES = [':head', ':options', ':override'];
/** Key names that must never be returned to anyone, not even the owner or an admin. */
const ALWAYS_LEAK = new Set(['password', 'passwordhash', 'totpsecret']);
/** Key names that make a leak high severity. */
const HIGH_KEYS = new Set(['password', 'passwordhash', 'totpsecret', 'token', 'accesstoken', 'refreshtoken', 'secret', 'apikey']);
/** A response shorter than this (e.g. `[]`, `{"data":[]}`) cannot prove that another user's object leaked. */
export const MIN_EVIDENCE_LEN = 20;
/** The unauthenticated profile. */
const ANON_ROLE = 'anon';

export const ALL_VERDICTS: readonly Verdict[] = [
  'BOLA_CONFIRMED', 'BOLA_LIKELY', 'BFLA', 'FIELD_LEAK', 'VERB_BYPASS', 'ENFORCED', 'PUBLIC', 'BASELINE', 'INCONCLUSIVE',
];

const OWASP: Record<FindingVerdict, string> = {
  BOLA_CONFIRMED: 'API1:2023', BOLA_LIKELY: 'API1:2023', BFLA: 'API5:2023', FIELD_LEAK: 'API3:2023', VERB_BYPASS: 'API5:2023',
};

/** `data[].passwordHash`, `password_hash` and `PasswordHash` all become `passwordhash`. */
export function normKey(k: string): string {
  const last = k.split('.').pop() ?? k;
  return last.replace(/\[\]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function isDenied(r: Status): boolean {
  return r.status === 401 || r.status === 403 || r.status === 404 || r.denied_hint === true;
}

export function isOk(r: Status): boolean {
  return r.status >= 200 && r.status < 300 && !isDenied(r);
}

export function jaccard(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 && b.length === 0) return 1;
  const setA = new Set(a);
  const setB = new Set(b);
  let inter = 0;
  for (const x of setA) if (setB.has(x)) inter += 1;
  const union = setA.size + setB.size - inter;
  return union === 0 ? 1 : inter / union;
}

export function lenClose(a: number, b: number): boolean {
  return Math.abs(a - b) <= 0.1 * Math.max(a, b, 1);
}

const round2 = (n: number): number => Math.round(n * 100) / 100;
const hasHighKey = (r: BatchRecord): boolean => r.sensitive_keys.some((k) => HIGH_KEYS.has(normKey(k)));
const alwaysLeaks = (r: BatchRecord): boolean => isOk(r) && r.sensitive_keys.some((k) => ALWAYS_LEAK.has(normKey(k)));
const strongBaseline = (b: BatchRecord): boolean => b.body_len >= MIN_EVIDENCE_LEN && b.json_keys.length > 0;

function evidenceOf(r: BatchRecord, ref: BatchRecord | null): FindingEvidence {
  return {
    status: r.status,
    body_len: r.body_len,
    baseline_status: ref ? ref.status : null,
    baseline_len: ref ? ref.body_len : null,
    jaccard: ref ? round2(jaccard(r.json_keys, ref.json_keys)) : null,
    hash_match: ref ? r.body_sha256 === ref.body_sha256 : false,
    denied_hint: r.denied_hint,
  };
}

function splitProbe(req: string): { base: string; probe: string | null } {
  for (const s of PROBE_SUFFIXES) if (req.endsWith(s)) return { base: req.slice(0, -s.length), probe: s.slice(1) };
  return { base: req, probe: null };
}

/** Verdict and severity for one (request, role) record. `ref` is the owner's (or an admin's) answer, if any. */
function judge(r: BatchRecord, ref: BatchRecord | null, adminRoles: Set<string>): Judgement {
  if (r.status >= 500 || r.status === 0) return { verdict: 'INCONCLUSIVE' };
  if (alwaysLeaks(r)) return { verdict: 'FIELD_LEAK', severity: 'high' };
  if (r.public) {
    if (isOk(r) && r.sensitive_keys.length > 0) return { verdict: 'FIELD_LEAK', severity: hasHighKey(r) ? 'high' : 'medium' };
    return { verdict: 'PUBLIC' };
  }
  if (adminRoles.has(r.role) || (r.owner !== null && r.role === r.owner)) return { verdict: 'BASELINE' };

  if (r.self) {
    if (isOk(r) && r.role === ANON_ROLE && r.sensitive_keys.length > 0) {
      return { verdict: 'FIELD_LEAK', severity: hasHighKey(r) ? 'high' : 'medium' };
    }
    if (isDenied(r)) return { verdict: 'ENFORCED' };
    // Own data is the expected answer; an anonymous 200 on a self endpoint is never "expected".
    return isOk(r) && r.role !== ANON_ROLE ? { verdict: 'BASELINE' } : { verdict: 'INCONCLUSIVE' };
  }

  if (r.admin_only) {
    if (isOk(r)) return { verdict: 'BFLA', severity: 'high' };
    return isDenied(r) ? { verdict: 'ENFORCED' } : { verdict: 'INCONCLUSIVE' };
  }

  if (isDenied(r)) return { verdict: 'ENFORCED' };
  if (!isOk(r)) return { verdict: 'INCONCLUSIVE' };
  const leak: Judgement | null = r.sensitive_keys.length > 0 ? { verdict: 'FIELD_LEAK', severity: hasHighKey(r) ? 'high' : 'medium' } : null;

  if (r.owner !== null) {
    if (!ref || !isOk(ref)) return leak ?? { verdict: 'INCONCLUSIVE' };
    if (strongBaseline(ref) && r.body_sha256 === ref.body_sha256) return { verdict: 'BOLA_CONFIRMED', severity: 'high' };
    if (
      strongBaseline(ref) && r.json_keys.length > 0 &&
      jaccard(r.json_keys, ref.json_keys) >= 0.8 && lenClose(r.body_len, ref.body_len)
    ) {
      return { verdict: 'BOLA_LIKELY', severity: hasHighKey(r) ? 'high' : 'medium' };
    }
  }
  return leak ?? { verdict: 'INCONCLUSIVE' };
}

/**
 * A probe proves a verb bypass when the GET was denied but HEAD or the method override succeeded, or OPTIONS
 * returned the same object as the reference answer (a plain CORS preflight 200/204 proves nothing).
 */
function probeBypasses(p: BatchRecord, kind: string, ref: BatchRecord | null): boolean {
  if (!isOk(p)) return false;
  if (kind !== 'options') return true;
  if (!ref || !isOk(ref) || !strongBaseline(ref) || p.json_keys.length === 0) return false;
  return p.body_sha256 === ref.body_sha256 || (jaccard(p.json_keys, ref.json_keys) >= 0.8 && lenClose(p.body_len, ref.body_len));
}

/**
 * Pure verdict engine: group by base request, judge each role against the owner's (or an admin's) answer,
 * then a second pass turns ENFORCED GET cells into VERB_BYPASS when a probe got through.
 */
export function diff(batch: AuthDiffBatch): DiffResult {
  const adminRoles = new Set(batch.admin_roles ?? (batch.roles.includes('admin') ? ['admin'] : []));
  const groups = new Map<string, BatchRecord[]>();
  const probes = new Map<string, { rec: BatchRecord; kind: string }[]>();

  for (const r of batch.records) {
    const { base, probe } = splitProbe(r.req);
    if (probe) {
      const key = `${base}\u0000${r.role}`;
      const list = probes.get(key) ?? [];
      list.push({ rec: r, kind: probe });
      probes.set(key, list);
    } else {
      const g = groups.get(base) ?? [];
      g.push(r);
      groups.set(base, g);
    }
  }

  const cells: DiffCell[] = [];
  const findings: DiffFinding[] = [];
  // The finding is filed on the base request; its evidence comes from `source` (the probe for a verb bypass).
  const pushFinding = (
    verdict: FindingVerdict, severity: Severity, r: BatchRecord, source: BatchRecord, ref: BatchRecord | null,
    extra?: Partial<FindingEvidence>,
  ): void => {
    findings.push({
      verdict, severity, owasp: OWASP[verdict], req: r.req, method: r.method, path_template: r.path_template,
      role: r.role, owner_role: r.owner, evidence: { ...evidenceOf(source, ref), ...(extra ?? {}) },
    });
  };

  for (const group of groups.values()) {
    const byRole = new Map(group.map((r) => [r.role, r]));
    const adminRef = group.find((r) => adminRoles.has(r.role) && isOk(r)) ?? null;
    for (const r of group) {
      const ref = r.owner !== null ? (byRole.get(r.owner) ?? null) : adminRef;
      let { verdict, severity } = judge(r, ref, adminRoles);

      if (verdict === 'ENFORCED' && r.method === 'GET') {
        const hit = (probes.get(`${r.req}\u0000${r.role}`) ?? []).find((p) => probeBypasses(p.rec, p.kind, ref));
        if (hit) {
          verdict = 'VERB_BYPASS';
          severity = 'medium';
          pushFinding('VERB_BYPASS', severity, r, hit.rec, ref, {
            base_status: r.status,
            probe_method: hit.kind === 'override' ? 'POST + X-HTTP-Method-Override: GET' : hit.rec.method,
            probe_status: hit.rec.status,
          });
          cells.push({ path_template: r.path_template, req: r.req, method: r.method, role: r.role, verdict });
          continue;
        }
      }

      cells.push({ path_template: r.path_template, req: r.req, method: r.method, role: r.role, verdict });
      if (severity) pushFinding(verdict as FindingVerdict, severity, r, r, ref);
    }
  }

  const counts = {} as VerdictCounts;
  for (const v of ALL_VERDICTS) counts[v] = 0;
  for (const c of cells) counts[c.verdict] += 1;
  return { cells, findings, counts };
}
