import { inCidr, parseIp, UserError } from '@workers-lab/engine';

export type ScopeKind = 'cidr' | 'ip' | 'host';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type EdgeStatus = 'open' | 'verified' | 'false_positive';

export interface ScopeEntry {
  target: string;
  kind: ScopeKind;
  label: string;
  added_by: number;
  created_at: number;
}

export interface AttackEdge {
  id: string;
  owner_id: number;
  src: string;
  dst: string;
  technique: string;
  tactic: string;
  severity: Severity;
  status: EdgeStatus;
  note: string;
  created_at: number;
}

export interface AttackChain {
  nodes: string[];
  edges: AttackEdge[];
  maxSeverity: Severity;
  score: number;
}

const HOST_RE = /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const TECHNIQUE_RE = /^T[0-9]{4}(?:\.[0-9]{3})?$/;

const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const TACTIC_MAP: Record<string, string> = {
  T1190: 'Initial Access',
  T1078: 'Initial Access',
  T1133: 'Initial Access',
  T1566: 'Initial Access',
  T1059: 'Execution',
  T1203: 'Execution',
  T1053: 'Persistence',
  T1136: 'Persistence',
  T1543: 'Persistence',
  T1068: 'Privilege Escalation',
  T1548: 'Privilege Escalation',
  T1134: 'Privilege Escalation',
  T1003: 'Credential Access',
  T1110: 'Credential Access',
  T1558: 'Credential Access',
  T1552: 'Credential Access',
  T1046: 'Discovery',
  T1087: 'Discovery',
  T1018: 'Discovery',
  T1021: 'Lateral Movement',
  T1550: 'Lateral Movement',
  T1570: 'Lateral Movement',
  T1005: 'Collection',
  T1041: 'Exfiltration',
};

export function tacticForTechnique(technique: string): string {
  const base = technique.split('.')[0] ?? technique;
  return TACTIC_MAP[base] ?? 'Lab Technique';
}

export function normalizeTarget(raw: string): string {
  return raw.trim().toLowerCase();
}

/** Validates and classifies a scope allow-list entry. Rejects overly broad ranges (e.g. /0.. /7 or bare *). */
export function parseScopeEntry(raw: string): { target: string; kind: ScopeKind } {
  const target = normalizeTarget(raw);
  if (!target || target.length > 120) {
    throw new UserError('Invalid target. Provide a lab CIDR (e.g. 10.10.0.0/24), IP, or hostname (e.g. dc01.oslab.local).');
  }
  if (target.includes('/')) {
    const [ipStr, prefixStr] = target.split('/');
    const ip = parseIp(ipStr ?? '');
    const prefix = Number(prefixStr);
    if (!ip || !Number.isInteger(prefix)) {
      throw new UserError('Invalid CIDR notation. Example: 10.10.0.0/24');
    }
    const minPrefix = ip.v === 4 ? 16 : 64;
    const maxPrefix = ip.v === 4 ? 32 : 128;
    if (prefix < minPrefix || prefix > maxPrefix) {
      throw new UserError(`CIDR prefix /${prefix} is too broad or invalid (allowed: /${minPrefix}.. /${maxPrefix}).`);
    }
    return { target, kind: 'cidr' };
  }
  if (parseIp(target)) {
    return { target, kind: 'ip' };
  }
  if (HOST_RE.test(target)) {
    return { target, kind: 'host' };
  }
  throw new UserError('Target must be a valid IPv4/IPv6 address, CIDR (/16.. /32), or FQDN hostname.');
}

/** Validates a node identifier (IP or hostname, not a CIDR). */
export function parseNodeTarget(raw: string): string {
  const target = normalizeTarget(raw);
  if (!target || target.length > 120 || target.includes('/')) {
    throw new UserError('Node must be a single lab IP or hostname (not a CIDR).');
  }
  if (parseIp(target) || (!target.startsWith('*.') && HOST_RE.test(target))) {
    return target;
  }
  throw new UserError(`Invalid node "${raw}". Use a lab IP (10.10.0.5) or hostname (web01.oslab.local).`);
}

export function parseTechnique(raw: string): string {
  const t = raw.trim().toUpperCase();
  if (!TECHNIQUE_RE.test(t)) {
    throw new UserError('Technique must be a MITRE ATT&CK ID like T1078 or T1021.002.');
  }
  return t;
}

export function parseSeverity(raw: string): Severity {
  const s = raw.trim().toLowerCase();
  if (s === 'low' || s === 'medium' || s === 'high' || s === 'critical') return s;
  throw new UserError('Severity must be one of: low, medium, high, critical.');
}

export function sanitizeNote(raw: string): string {
  return raw.trim().replace(/\s+/g, ' ').slice(0, 240);
}

/**
 * Fail-Closed scope matcher:
 * - Empty allow-list => always returns { allowed: false }.
 * - Exact IP match, CIDR match, exact hostname match, or *.suffix match.
 */
export function evaluateScope(candidateRaw: string, scope: Pick<ScopeEntry, 'target' | 'kind'>[]): { allowed: boolean; matched?: string; reason: string } {
  if (!scope.length) {
    return { allowed: false, reason: 'Scope allow-list is empty (fail-closed).' };
  }
  const candidate = normalizeTarget(candidateRaw);
  const parsedIp = parseIp(candidate);
  for (const entry of scope) {
    if (entry.kind === 'ip' && parsedIp && entry.target === candidate) {
      return { allowed: true, matched: entry.target, reason: `Matched IP ${entry.target}` };
    }
    if (entry.kind === 'cidr' && parsedIp && inCidr(candidate, entry.target)) {
      return { allowed: true, matched: entry.target, reason: `Matched CIDR ${entry.target}` };
    }
    if (entry.kind === 'host' && !parsedIp) {
      if (entry.target.startsWith('*.')) {
        const suffix = entry.target.slice(1); // ".oslab.local"
        if (candidate.endsWith(suffix) && candidate.length > suffix.length) {
          return { allowed: true, matched: entry.target, reason: `Matched wildcard ${entry.target}` };
        }
      } else if (entry.target === candidate) {
        return { allowed: true, matched: entry.target, reason: `Matched host ${entry.target}` };
      }
    }
  }
  return { allowed: false, reason: `Target "${candidate}" is outside the authorized lab scope.` };
}

/**
 * Reconstructs loop-free attack chains (length 1..5 hops) from active edges (open + verified).
 * Sorted by risk score descending (longer + higher severity chains first).
 */
export function buildAttackChains(edges: AttackEdge[], filterNode?: string, maxChains = 10): AttackChain[] {
  const active = edges.filter((e) => e.status !== 'false_positive');
  const adj = new Map<string, AttackEdge[]>();
  const inDegree = new Map<string, number>();

  for (const edge of active) {
    const list = adj.get(edge.src) ?? [];
    list.push(edge);
    adj.set(edge.src, list);
    inDegree.set(edge.dst, (inDegree.get(edge.dst) ?? 0) + 1);
    if (!inDegree.has(edge.src)) inDegree.set(edge.src, 0);
  }

  const starts = [...adj.keys()].filter((n) => (inDegree.get(n) ?? 0) === 0);
  const seeds = starts.length ? starts : [...adj.keys()];
  const chains: AttackChain[] = [];
  const MAX_HOPS = 5;

  function dfs(node: string, pathNodes: string[], pathEdges: AttackEdge[]) {
    if (chains.length >= 100) return;
    const nextEdges = (adj.get(node) ?? []).filter((e) => !pathNodes.includes(e.dst));
    if (!nextEdges.length || pathEdges.length >= MAX_HOPS) {
      if (pathEdges.length > 0) {
        let maxWeight = 1;
        let maxSeverity: Severity = 'low';
        let score = 0;
        for (const e of pathEdges) {
          const w = SEVERITY_WEIGHT[e.severity];
          score += w * 10;
          if (w > maxWeight) {
            maxWeight = w;
            maxSeverity = e.severity;
          }
        }
        // Bonus for multi-hop chains
        score += (pathEdges.length - 1) * 15;
        chains.push({ nodes: [...pathNodes], edges: [...pathEdges], maxSeverity, score });
      }
      return;
    }
    for (const edge of nextEdges) {
      pathNodes.push(edge.dst);
      pathEdges.push(edge);
      dfs(edge.dst, pathNodes, pathEdges);
      pathEdges.pop();
      pathNodes.pop();
    }
  }

  for (const s of seeds) {
    dfs(s, [s], []);
  }

  const normalizedFilter = filterNode ? normalizeTarget(filterNode) : '';
  const filtered = normalizedFilter
    ? chains.filter((c) => c.nodes.includes(normalizedFilter))
    : chains;

  filtered.sort((a, b) => b.score - a.score || b.edges.length - a.edges.length);
  return filtered.slice(0, maxChains);
}
