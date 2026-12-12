import { test } from 'node:test';
import assert from 'node:assert/strict';
import { collectUsage, level, onTrack, worst } from '../lib/cf-usage.mjs';

const reply = (rows) => Response.json({ data: { viewer: { accounts: [{ rows }] } } });

test('levels and the daily pace', () => {
  assert.equal(level(null, 100), 'unknown');
  assert.equal(level(69, 100), 'ok');
  assert.equal(level(70, 100), 'warn');
  assert.equal(level(90, 100), 'critical');
  assert.equal(onTrack(40, 100, new Date('2026-12-12T06:00:00Z')), true);
  assert.equal(onTrack(40, 100, new Date('2026-12-12T01:00:00Z')), false);
});

test('adds up usage, takes storage per resource, and keeps what cannot be read unknown', async () => {
  const fake = async (url, init) => {
    if (String(url).includes('/access/users')) return Response.json({ success: false, errors: [{ message: 'Authentication error' }] });
    const { query } = JSON.parse(init.body);
    if (query.includes('kvOperations')) return reply([{ sum: { requests: 950 }, dimensions: { actionType: 'write' } }, { sum: { requests: 5 }, dimensions: { actionType: 'read' } }]);
    if (query.includes('d1Storage')) return reply([10, 30].map((n) => ({ max: { databaseSizeBytes: n }, dimensions: { databaseId: 'a' } })));
    if (query.includes('aiInference')) return Response.json({ errors: [{ message: 'unknown field' }] });
    if (query.includes('cpuTimeP99')) return reply([{ sum: { requests: 9, errors: 1 }, quantiles: { cpuTimeP99: 8000 }, dimensions: { scriptName: 'bot' } }]);
    if (query.includes('scriptName status')) return reply([{ sum: { requests: 2 }, dimensions: { scriptName: 'bot', status: 'exceededResources' } }]);
    return reply([]);
  };
  const report = await collectUsage({ accountId: 'x', token: 't', fetch: fake, now: new Date('2026-12-12T01:00:00Z') });
  const m = Object.fromEntries(report.metrics.map((x) => [x.id, x]));
  assert.deepEqual([m.kv_writes.used, m.kv_writes.level], [950, 'critical']);
  assert.equal(m.d1_storage.used, 30);
  assert.equal(m.worker_requests.used, 9);
  assert.deepEqual([m.ai_neurons.level, m.ai_neurons.note], ['unknown', 'unknown field']);
  assert.deepEqual([m.access_seats.level, m.access_seats.used], ['unknown', null]);
  assert.deepEqual([report.workers[0].level, report.workers[0].exceeded], ['critical', 2]);
  assert.equal(worst(report), 'critical');
});
