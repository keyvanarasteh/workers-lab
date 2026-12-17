import { UserError } from './engine/validate.js';

const HOST_RE = /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const TECHNIQUE_RE = /^T[0-9]{4}(?:\.[0-9]{3})?$/;

const SEVERITY_WEIGHT = { low: 1, medium: 2, high: 3, critical: 4 };

const TACTIC_MAP = {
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

export function parseIpv4(raw) {
  const parts = String(raw).split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const oct = Number(p);
    if (oct < 0 || oct > 255) return null;
    num = (num * 256) + oct;
  }
  return num >>> 0;
}

export function ipv4InCidr(ipStr, cidr) {
  const [netStr, prefixStr] = String(cidr).split('/');
  const ip = parseIpv4(ipStr);
  const net = parseIpv4(netStr);
  const prefix = Number(prefixStr);
  if (ip === null || net === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}

export function normalizeTarget(raw) {
  return String(raw ?? '').trim().toLowerCase();
}

export function tacticForTechnique(technique) {
  const base = String(technique).split('.')[0];
  return TACTIC_MAP[base] ?? 'Lab Technique';
}

export function parseScopeEntry(raw) {
  const target = normalizeTarget(raw);
  if (!target || target.length > 120) {
    throw new UserError('Invalid target. Provide a lab CIDR (e.g. 10.10.0.0/24), IPv4, or hostname (e.g. dc01.oslab.local).');
  }
  if (target.includes('/')) {
    const [ipStr, prefixStr] = target.split('/');
    const prefix = Number(prefixStr);
    if (parseIpv4(ipStr) === null || !Number.isInteger(prefix) || prefix < 16 || prefix > 32) {
      throw new UserError('Invalid CIDR. Allowed IPv4 prefix range is /16.. /32 (e.g. 10.10.0.0/24).');
    }
    return { target, kind: 'cidr' };
  }
  if (parseIpv4(target) !== null) return { target, kind: 'ip' };
  if (HOST_RE.test(target)) return { target, kind: 'host' };
  throw new UserError('Target must be a valid IPv4 address, /16.. /32 CIDR, or FQDN hostname.');
}

export function parseNodeTarget(raw) {
  const target = normalizeTarget(raw);
  if (!target || target.length > 120 || target.includes('/')) {
    throw new UserError('Node must be a single lab IPv4 or hostname (not a CIDR).');
  }
  if (parseIpv4(target) !== null || (!target.startsWith('*.') && HOST_RE.test(target))) return target;
  throw new UserError(`Invalid node "${raw}". Use a lab IP (10.10.0.5) or hostname (web01.oslab.local).`);
}

export function parseTechnique(raw) {
  const t = String(raw ?? '').trim().toUpperCase();
  if (!TECHNIQUE_RE.test(t)) throw new UserError('Technique must be a MITRE ATT&CK ID like T1078 or T1021.002.');
  return t;
}

export function parseSeverity(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'low' || s === 'medium' || s === 'high' || s === 'critical') return s;
  throw new UserError('Severity must be one of: low, medium, high, critical.');
}

export function sanitizeNote(raw) {
  return String(raw ?? '').trim().replace(/\s+/g, ' ').slice(0, 240);
}

/** Fail-Closed scope matcher: empty allow-list always blocks. */
export function evaluateScope(candidateRaw, scope) {
  if (!scope.length) {
    return { allowed: false, reason: 'Scope allow-list is empty (fail-closed).' };
  }
  const candidate = normalizeTarget(candidateRaw);
  const isIp = parseIpv4(candidate) !== null;
  for (const entry of scope) {
    if (entry.kind === 'ip' && isIp && entry.target === candidate) {
      return { allowed: true, matched: entry.target, reason: `Matched IP ${entry.target}` };
    }
    if (entry.kind === 'cidr' && isIp && ipv4InCidr(candidate, entry.target)) {
      return { allowed: true, matched: entry.target, reason: `Matched CIDR ${entry.target}` };
    }
    if (entry.kind === 'host' && !isIp) {
      if (entry.target.startsWith('*.')) {
        const suffix = entry.target.slice(1);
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

export function buildAttackChains(edges, filterNode = '', maxChains = 10) {
  const active = edges.filter((e) => e.status !== 'false_positive');
  const adj = new Map();
  const inDegree = new Map();

  for (const edge of active) {
    const list = adj.get(edge.src) ?? [];
    list.push(edge);
    adj.set(edge.src, list);
    inDegree.set(edge.dst, (inDegree.get(edge.dst) ?? 0) + 1);
    if (!inDegree.has(edge.src)) inDegree.set(edge.src, 0);
  }

  const starts = [...adj.keys()].filter((n) => (inDegree.get(n) ?? 0) === 0);
  const seeds = starts.length ? starts : [...adj.keys()];
  const chains = [];
  const MAX_HOPS = 5;

  function dfs(node, pathNodes, pathEdges) {
    if (chains.length >= 100) return;
    const nextEdges = (adj.get(node) ?? []).filter((e) => !pathNodes.includes(e.dst));
    if (!nextEdges.length || pathEdges.length >= MAX_HOPS) {
      if (pathEdges.length > 0) {
        let maxWeight = 1;
        let maxSeverity = 'low';
        let score = 0;
        for (const e of pathEdges) {
          const w = SEVERITY_WEIGHT[e.severity] ?? 1;
          score += w * 10;
          if (w > maxWeight) {
            maxWeight = w;
            maxSeverity = e.severity;
          }
        }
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

  for (const s of seeds) dfs(s, [s], []);

  const normFilter = filterNode ? normalizeTarget(filterNode) : '';
  const filtered = normFilter ? chains.filter((c) => c.nodes.includes(normFilter)) : chains;
  filtered.sort((a, b) => b.score - a.score || b.edges.length - a.edges.length);
  return filtered.slice(0, maxChains);
}
