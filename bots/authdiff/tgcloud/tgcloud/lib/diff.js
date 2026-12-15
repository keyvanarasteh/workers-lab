const PROBE_SUFFIXES = [':head', ':options', ':override'];
const HIGH_SENSITIVE_KEYS = new Set(['password', 'passwordhash', 'token', 'totpsecret']);

const ALL_VERDICTS = [
  'BOLA_CONFIRMED',
  'BOLA_LIKELY',
  'BFLA',
  'FIELD_LEAK',
  'VERB_BYPASS',
  'ENFORCED',
  'PUBLIC',
  'BASELINE',
  'INCONCLUSIVE',
];

function emptyCounts() {
  const counts = {};
  for (const v of ALL_VERDICTS) counts[v] = 0;
  return counts;
}

function splitProbeReq(req) {
  for (const suffix of PROBE_SUFFIXES) {
    if (req.endsWith(suffix)) {
      return { baseReq: req.slice(0, -suffix.length), isProbe: true };
    }
  }
  return { baseReq: req, isProbe: false };
}

export function isDenied(r) {
  return r.status === 401 || r.status === 403 || r.status === 404 || r.denied_hint === true;
}

export function isOk(r) {
  return r.status >= 200 && r.status < 300 && !isDenied(r);
}

export function jaccard(a, b) {
  if (a.length === 0 && b.length === 0) return 1;
  const setA = new Set(a);
  const setB = new Set(b);
  let intersection = 0;
  for (const item of setA) {
    if (setB.has(item)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 1 : intersection / union;
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

/** OPTIONS answering 200/204 is a normal CORS preflight; it only counts as a bypass when it returned real data. */
export function probeShowsData(p) {
  if (!isOk(p)) return false;
  if (p.method === 'OPTIONS') return p.body_len > 0 && p.json_keys.length > 0;
  return true;
}

export function lenClose(a, b) {
  return Math.abs(a - b) <= 0.1 * Math.max(a, b, 1);
}

function buildEvidence(r, baseline) {
  return {
    status: r.status,
    body_len: r.body_len,
    baseline_status: baseline ? baseline.status : null,
    baseline_len: baseline ? baseline.body_len : null,
    jaccard: baseline ? round2(jaccard(r.json_keys, baseline.json_keys)) : null,
    hash_match: baseline ? r.body_sha256 === baseline.body_sha256 : false,
    denied_hint: r.denied_hint,
  };
}

function fieldLeakSeverity(sensitiveKeys) {
  for (const k of sensitiveKeys) {
    if (HIGH_SENSITIVE_KEYS.has(k.toLowerCase())) return 'high';
  }
  return 'medium';
}

/** Pure authorization diff engine: single O(n) pass after grouping by base request ID, then pass-2 verb bypass check. */
export function diff(batch) {
  const baseGroups = new Map();
  const probesByBaseReq = new Map();

  for (const rec of batch.records) {
    const { baseReq, isProbe } = splitProbeReq(rec.req);
    if (isProbe) {
      let byRole = probesByBaseReq.get(baseReq);
      if (!byRole) {
        byRole = new Map();
        probesByBaseReq.set(baseReq, byRole);
      }
      let list = byRole.get(rec.role);
      if (!list) {
        list = [];
        byRole.set(rec.role, list);
      }
      list.push(rec);
    } else {
      let group = baseGroups.get(rec.req);
      if (!group) {
        group = [];
        baseGroups.set(rec.req, group);
      }
      group.push(rec);
    }
  }

  const cells = [];
  const findings = [];
  const pass1Items = [];

  for (const group of baseGroups.values()) {
    const byRole = new Map();
    for (const r of group) {
      if (!byRole.has(r.role)) byRole.set(r.role, r);
    }

    for (const r of group) {
      const baseline = r.owner !== null ? (byRole.get(r.owner) ?? null) : null;
      let verdict;

      if (r.public === true) {
        verdict = 'PUBLIC';
      } else if (r.status >= 500 || r.status === 0) {
        verdict = 'INCONCLUSIVE';
      } else if (r.role === 'admin' || (r.owner !== null && r.role === r.owner)) {
        verdict = 'BASELINE';
      } else if (r.admin_only === true && isOk(r)) {
        verdict = 'BFLA';
      } else if (r.owner !== null && (!baseline || !isOk(baseline))) {
        verdict = 'INCONCLUSIVE';
      } else if (r.owner !== null && isOk(r) && baseline !== null && r.body_sha256 === baseline.body_sha256) {
        verdict = 'BOLA_CONFIRMED';
      } else if (
        r.owner !== null &&
        isOk(r) &&
        baseline !== null &&
        jaccard(r.json_keys, baseline.json_keys) >= 0.8 &&
        lenClose(r.body_len, baseline.body_len)
      ) {
        verdict = 'BOLA_LIKELY';
      } else if (isOk(r) && r.sensitive_keys.length > 0 && r.self !== true) {
        verdict = 'FIELD_LEAK';
      } else if (isDenied(r)) {
        verdict = 'ENFORCED';
      } else {
        verdict = 'INCONCLUSIVE';
      }

      const cell = {
        path_template: r.path_template,
        req: r.req,
        method: r.method,
        role: r.role,
        verdict,
      };
      cells.push(cell);
      pass1Items.push({ cell, record: r, baseline });

      if (verdict === 'BFLA') {
        findings.push({
          verdict,
          severity: 'high',
          owasp: 'API5:2023',
          req: r.req,
          method: r.method,
          path_template: r.path_template,
          role: r.role,
          owner_role: r.owner,
          evidence: buildEvidence(r, baseline),
        });
      } else if (verdict === 'BOLA_CONFIRMED') {
        findings.push({
          verdict,
          severity: 'high',
          owasp: 'API1:2023',
          req: r.req,
          method: r.method,
          path_template: r.path_template,
          role: r.role,
          owner_role: r.owner,
          evidence: buildEvidence(r, baseline),
        });
      } else if (verdict === 'BOLA_LIKELY') {
        findings.push({
          verdict,
          severity: 'medium',
          owasp: 'API1:2023',
          req: r.req,
          method: r.method,
          path_template: r.path_template,
          role: r.role,
          owner_role: r.owner,
          evidence: buildEvidence(r, baseline),
        });
      } else if (verdict === 'FIELD_LEAK') {
        findings.push({
          verdict,
          severity: fieldLeakSeverity(r.sensitive_keys),
          owasp: 'API3:2023',
          req: r.req,
          method: r.method,
          path_template: r.path_template,
          role: r.role,
          owner_role: r.owner,
          evidence: buildEvidence(r, baseline),
        });
      }
    }
  }

  // Pass 2: verb bypass check keyed by base req id and role, only when base GET cell is ENFORCED.
  for (const item of pass1Items) {
    const { cell, record, baseline } = item;
    if (cell.method !== 'GET' || cell.verdict !== 'ENFORCED') continue;
    const probes = probesByBaseReq.get(cell.req)?.get(cell.role);
    if (!probes) continue;

    const okProbe = probes.find((p) => probeShowsData(p));
    if (!okProbe) continue;

    cell.verdict = 'VERB_BYPASS';
    const evidence = buildEvidence(record, baseline);
    evidence.base_status = record.status;
    evidence.probe_method = okProbe.req.endsWith(':override') ? 'POST:override' : okProbe.method;
    evidence.probe_status = okProbe.status;

    findings.push({
      verdict: 'VERB_BYPASS',
      severity: 'medium',
      owasp: 'API5:2023',
      req: record.req,
      method: record.method,
      path_template: record.path_template,
      role: record.role,
      owner_role: record.owner,
      evidence,
    });
  }

  const counts = emptyCounts();
  for (const c of cells) counts[c.verdict] += 1;

  return { cells, findings, counts };
}
