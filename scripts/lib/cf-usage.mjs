/**
 * Reads this account's usage from Cloudflare and compares it with the free plan's limits
 * (knowledge/10-cloudflare-free-limits.md). Read-only, no dependencies; works in Node and in a Worker.
 * A value that cannot be read is `unknown`, never `ok`. Adaptive analytics are sampled: treat as close estimates.
 */
const API = 'https://api.cloudflare.com/client/v4';
export const WARN_AT = 0.7;
export const CRITICAL_AT = 0.9;
export const CPU_LIMIT_MS = 10;
const GB = 1e9;

export function level(used, limit) {
  if (used == null) return 'unknown';
  const r = used / limit;
  return r >= CRITICAL_AT ? 'critical' : r >= WARN_AT ? 'warn' : 'ok';
}

/** A daily quota that will run out before 00:00 UTC at today's pace; judged only after 6 h, to avoid noise. */
export function onTrack(used, limit, now) {
  const elapsed = (now.getTime() % 86_400_000) / 86_400_000;
  return used != null && elapsed >= 0.25 && used / elapsed > limit;
}

const sum = (rows, pick) => rows.reduce((n, r) => n + (pick(r) ?? 0), 0);
/** storage is a gauge: the largest sample per resource, added up */
const perResource = (rows, key, pick) => {
  const max = new Map();
  for (const r of rows) max.set(r.dimensions[key], Math.max(max.get(r.dimensions[key]) ?? 0, pick(r) ?? 0));
  return [...max.values()];
};
const kv = (type) => (rows) => sum(rows.filter((r) => r.dimensions.actionType === type), (r) => r.sum.requests);

const day = 'filter: { date_geq: $day, date_leq: $day }';
const two = 'filter: { date_geq: $since, date_leq: $day }';
const DATASETS = {
  workers: `workersInvocationsAdaptive(limit: 1000, ${day}) { sum { requests errors } quantiles { cpuTimeP99 } dimensions { scriptName } }`,
  outcomes: `workersInvocationsAdaptive(limit: 5000, ${day}) { sum { requests } dimensions { scriptName status } }`,
  d1: `d1AnalyticsAdaptiveGroups(limit: 1000, ${day}) { sum { rowsRead rowsWritten } }`,
  d1size: `d1StorageAdaptiveGroups(limit: 1000, ${two}) { max { databaseSizeBytes } dimensions { databaseId } }`,
  kv: `kvOperationsAdaptiveGroups(limit: 1000, ${day}) { sum { requests } dimensions { actionType } }`,
  kvsize: `kvStorageAdaptiveGroups(limit: 1000, ${two}) { max { byteCount } dimensions { namespaceId } }`,
  queues: `queueMessageOperationsAdaptiveGroups(limit: 1000, ${day}) { sum { billableOperations } }`,
  ai: `aiInferenceAdaptiveGroups(limit: 1000, ${day}) { sum { totalNeurons } }`,
  dorequests: `durableObjectsInvocationsAdaptiveGroups(limit: 1000, ${day}) { sum { requests } }`,
  doperiod: `durableObjectsPeriodicGroups(limit: 1000, ${day}) { sum { duration rowsRead rowsWritten } }`,
};

/** [id, label, dataset, value from its rows, free limit, unit, resets daily] */
const METRICS = [
  ['worker_requests', 'Workers requests', 'workers', (r) => sum(r, (x) => x.sum.requests), 100_000, 'requests', true],
  ['d1_rows_read', 'D1 rows read', 'd1', (r) => sum(r, (x) => x.sum.rowsRead), 5_000_000, 'rows', true],
  ['d1_rows_written', 'D1 rows written', 'd1', (r) => sum(r, (x) => x.sum.rowsWritten), 100_000, 'rows', true],
  ['d1_storage', 'D1 storage, all databases', 'd1size', (r) => sum(perResource(r, 'databaseId', (x) => x.max.databaseSizeBytes), (n) => n), 5 * GB, 'bytes', false],
  ['d1_largest', 'D1 largest database', 'd1size', (r) => Math.max(0, ...perResource(r, 'databaseId', (x) => x.max.databaseSizeBytes)), 0.5 * GB, 'bytes', false],
  ['kv_reads', 'KV reads', 'kv', kv('read'), 100_000, 'operations', true],
  ['kv_writes', 'KV writes', 'kv', kv('write'), 1_000, 'operations', true],
  ['kv_deletes', 'KV deletes', 'kv', kv('delete'), 1_000, 'operations', true],
  ['kv_lists', 'KV list requests', 'kv', kv('list'), 1_000, 'operations', true],
  ['kv_storage', 'KV storage', 'kvsize', (r) => sum(perResource(r, 'namespaceId', (x) => x.max.byteCount), (n) => n), GB, 'bytes', false],
  ['queue_ops', 'Queues operations', 'queues', (r) => sum(r, (x) => x.sum.billableOperations), 10_000, 'operations', true],
  ['ai_neurons', 'Workers AI neurons', 'ai', (r) => sum(r, (x) => x.sum.totalNeurons), 10_000, 'neurons', true],
  ['do_requests', 'Durable Object requests', 'dorequests', (r) => sum(r, (x) => x.sum.requests), 100_000, 'requests', true],
  ['do_duration', 'Durable Object duration', 'doperiod', (r) => sum(r, (x) => x.sum.duration), 13_000, 'GB-s', true],
  ['do_rows_read', 'Durable Object rows read', 'doperiod', (r) => sum(r, (x) => x.sum.rowsRead), 5_000_000, 'rows', true],
  ['do_rows_written', 'Durable Object rows written', 'doperiod', (r) => sum(r, (x) => x.sum.rowsWritten), 100_000, 'rows', true],
];

async function dataset(fetcher, token, accountId, body, variables) {
  const res = await fetcher(`${API}/graphql`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      query: `query($account: string!, $day: Date!${body.includes('$since') ? ', $since: Date!' : ''}) { viewer { accounts(filter: { accountTag: $account }) { rows: ${body} } } }`,
      variables: { account: accountId, ...variables },
    }),
  });
  const json = await res.json().catch(() => ({}));
  const rows = json.data?.viewer?.accounts?.[0]?.rows;
  if (json.errors?.length || !rows) throw new Error(json.errors?.[0]?.message ?? `HTTP ${res.status}`);
  return rows;
}

/** Zero Trust seats in use; needs its own token permission, so it fails on its own. */
async function seats(fetcher, token, accountId) {
  let used = 0;
  for (let page = 1; page <= 10; page++) {
    const res = await fetcher(`${API}/accounts/${accountId}/access/users?per_page=100&page=${page}`, { headers: { authorization: `Bearer ${token}` } });
    const json = await res.json().catch(() => ({}));
    if (!json.success) throw new Error(json.errors?.[0]?.message ?? `HTTP ${res.status}`);
    used += json.result.filter((u) => u.access_seat || u.gateway_seat).length;
    if (page >= (json.result_info?.total_pages ?? 1)) return used;
  }
  throw new Error('too many pages of users');
}

export async function collectUsage({ accountId, token, fetch: fetcher = (...a) => fetch(...a), now = new Date() }) {
  const variables = { day: now.toISOString().slice(0, 10), since: new Date(now.getTime() - 86_400_000).toISOString().slice(0, 10) };
  const data = {};
  const failed = {};
  await Promise.all(Object.entries(DATASETS).map(async ([name, body]) => {
    try {
      data[name] = await dataset(fetcher, token, accountId, body, variables);
    } catch (err) {
      failed[name] = String(err.message ?? err).slice(0, 200);
    }
  }));

  const metrics = METRICS.map(([id, label, source, pick, limit, unit, daily]) => {
    const used = data[source] ? pick(data[source]) : null;
    const m = { id, label, used, limit, unit, daily, level: level(used, limit) };
    if (used == null) m.note = failed[source];
    else if (daily && onTrack(used, limit, now)) {
      m.note = 'on track to pass the limit today';
      if (m.level === 'ok') m.level = 'warn';
    }
    return m;
  });

  const seat = { id: 'access_seats', label: 'Zero Trust seats', used: null, limit: 50, unit: 'users', daily: false };
  try {
    seat.used = await seats(fetcher, token, accountId);
  } catch (err) {
    seat.note = String(err.message ?? err).slice(0, 200);
  }
  metrics.push({ ...seat, level: level(seat.used, seat.limit) });

  const workers = (data.workers ?? []).map((w) => {
    const name = w.dimensions.scriptName;
    const cpuP99Ms = w.quantiles.cpuTimeP99 / 1000;
    const killed = data.outcomes
      ? sum(data.outcomes.filter((o) => o.dimensions.scriptName === name && o.dimensions.status === 'exceededResources'), (o) => o.sum.requests)
      : null;
    // p99 near the 10 ms limit is a warning; a request Cloudflare actually stopped is critical
    const state = killed ? 'critical' : cpuP99Ms >= CPU_LIMIT_MS * WARN_AT ? 'warn' : killed === null ? 'unknown' : 'ok';
    return { name, requests: w.sum.requests, errors: w.sum.errors, cpuP99Ms, exceeded: killed, level: state };
  }).sort((a, b) => b.requests - a.requests);

  return { at: now.toISOString(), day: variables.day, metrics, workers };
}

/** The worst state present: critical, then warn, then unknown, then ok. */
export function worst(report) {
  const all = [...report.metrics, ...report.workers].map((x) => x.level);
  return ['critical', 'warn', 'unknown'].find((l) => all.includes(l)) ?? 'ok';
}
