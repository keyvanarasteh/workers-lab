import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Env } from '@workers-lab/engine';
import { adminPage } from '../admin';
import { agentKeyFor, processBatch } from '../ingest';
import { mcp, mcpMethodNotAllowed } from '../mcp';
import { memoryD1 } from './d1';

const ADMIN = 42;
const OTHER_ADMIN = 99;
const MASTER_KEY = 'test-agent-key-not-real';
const HOST = '192.168.56.10:3000';

function makeEnv(scope: string[] = [HOST], extra: Record<string, unknown> = {}) {
  const d1 = memoryD1();
  for (const h of scope) d1.exec('INSERT INTO ad_scope (host, added_by, added_at) VALUES (?, ?, ?)', h, ADMIN, 1);
  const env = {
    DB: d1.db,
    ADMIN_CHAT_IDS: `${ADMIN},${OTHER_ADMIN}`,
    AUTHDIFF_AGENT_KEY: MASTER_KEY,
    TELEGRAM_BOT_TOKEN: 'test-token-not-real',
    PUBLIC_URL: 'https://REPLACE_WITH_WORKER_URL',
    ACCESS_TEAM_DOMAIN: '',
    ACCESS_AUD: '',
    ACCESS_ADMIN_AUD: '',
    ACCESS_ADMIN_EMAILS: '',
    ...extra,
  } as unknown as Env;
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  return { d1, env, ctx };
}

function rpcReq(body: unknown, headers: Record<string, string> = {}) {
  return new Request('https://w.example/m/authdiff/mcp', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function b64url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function makeSignedAccessJwt(teamDomain: string, aud: string, email: string) {
  const kp = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey & { kid?: string };
  pubJwk.kid = 'ad-k1';

  const now = Math.floor(Date.now() / 1000);
  const enc = new TextEncoder();
  const h = b64url(enc.encode(JSON.stringify({ alg: 'RS256', kid: 'ad-k1' })));
  const p = b64url(
    enc.encode(
      JSON.stringify({
        iss: `https://${teamDomain}`,
        aud: [aud],
        exp: now + 300,
        nbf: now - 10,
        sub: 'user-1',
        email,
      }),
    ),
  );
  const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, enc.encode(`${h}.${p}`)));
  return { jwt: `${h}.${p}.${b64url(sig)}`, jwks: { keys: [pubJwk] } };
}

test('mcp: rejects browser Origin, non-POST methods, missing secret, and invalid Bearer tokens without D1 writes', async () => {
  const { d1, env, ctx } = makeEnv();
  const validKey = await agentKeyFor(MASTER_KEY, String(ADMIN));

  assert.equal((await mcpMethodNotAllowed(new Request('https://w.example/m/authdiff/mcp'), env, ctx, {})).status, 405);

  const originRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${validKey}`, origin: 'https://evil.example' }),
    env,
    ctx,
    {},
  );
  assert.equal(originRes.status, 403);

  const closed = makeEnv([HOST], { AUTHDIFF_AGENT_KEY: '' });
  assert.equal(
    (await mcp(rpcReq({ jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${validKey}` }), closed.env, closed.ctx, {})).status,
    503,
  );

  for (const auth of ['', 'Bearer not-hex', `Bearer ${'0'.repeat(64)}`, `Bearer ${MASTER_KEY}`]) {
    const res = await mcp(rpcReq({ jsonrpc: '2.0', id: 1, method: 'ping' }, auth ? { authorization: auth } : {}), env, ctx, {});
    assert.equal(res.status, 401);
  }
  assert.equal(d1.rows('SELECT * FROM ad_audit').length, 0);
});

test('mcp: initialize, ping, tools/list, and fail-closed authdiff_check_scope', async () => {
  const empty = makeEnv([]);
  const key = await agentKeyFor(MASTER_KEY, String(ADMIN));
  const auth = { authorization: `Bearer ${key}` };

  const init = await mcp(rpcReq({ jsonrpc: '2.0', id: 1, method: 'initialize' }, auth), empty.env, empty.ctx, {});
  assert.equal(init.status, 200);
  const initBody = (await init.json()) as { result: { serverInfo: { name: string } } };
  assert.equal(initBody.result.serverInfo.name, 'authdiff');

  const listRes = await mcp(rpcReq({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, auth), empty.env, empty.ctx, {});
  const listBody = (await listRes.json()) as { result: { tools: { name: string }[] } };
  assert.deepEqual(
    listBody.result.tools.map((t) => t.name),
    ['authdiff_check_scope', 'authdiff_list_runs', 'authdiff_get_findings', 'authdiff_compare_runs'],
  );

  const emptyScopeRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'authdiff_check_scope', arguments: { url: `http://${HOST}/rest/basket/1` } } }, auth),
    empty.env,
    empty.ctx,
    {},
  );
  const emptyScopeBody = (await emptyScopeRes.json()) as { result: { structuredContent: { allowed: boolean; code: string } } };
  assert.equal(emptyScopeBody.result.structuredContent.allowed, false);
  assert.equal(emptyScopeBody.result.structuredContent.code, 'SCOPE_EMPTY');

  const scoped = makeEnv([HOST]);
  const outRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'authdiff_check_scope', arguments: { url: 'https://example.com/api' } } }, auth),
    scoped.env,
    scoped.ctx,
    {},
  );
  const outBody = (await outRes.json()) as { result: { structuredContent: { allowed: boolean; code: string } } };
  assert.equal(outBody.result.structuredContent.allowed, false);
  assert.equal(outBody.result.structuredContent.code, 'OUT_OF_SCOPE');

  const okRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'authdiff_check_scope', arguments: { url: `http://${HOST}/api/Users` } } }, auth),
    scoped.env,
    scoped.ctx,
    {},
  );
  const okBody = (await okRes.json()) as { result: { structuredContent: { allowed: boolean; code: string; host: string } } };
  assert.equal(okBody.result.structuredContent.allowed, true);
  assert.equal(okBody.result.structuredContent.code, 'IN_SCOPE');
  assert.equal(okBody.result.structuredContent.host, HOST);
  assert.equal(scoped.d1.rows("SELECT * FROM ad_audit WHERE action = 'mcp_scope_check'").length, 2);
});

test('mcp: authdiff_list_runs and authdiff_get_findings isolate runs by authenticated admin', async () => {
  const { env, ctx } = makeEnv([HOST]);
  const batch = JSON.stringify({
    version: 1,
    agent: 'authdiff-agent/1.0',
    label: 'juice-shop',
    roles: ['anon', 'user_a', 'user_b'],
    records: [
      { req: 'b1', method: 'GET', url: `http://${HOST}/rest/basket/1`, path_template: '/rest/basket/{id}', owner: 'user_a', role: 'user_a', status: 200, body_len: 120, json_keys: ['data.id'], body_sha256: 'a'.repeat(64), denied_hint: false, sensitive_keys: [] },
      { req: 'b1', method: 'GET', url: `http://${HOST}/rest/basket/1`, path_template: '/rest/basket/{id}', owner: 'user_a', role: 'user_b', status: 200, body_len: 120, json_keys: ['data.id'], body_sha256: 'a'.repeat(64), denied_hint: false, sensitive_keys: [] },
    ],
  });
  const saved = await processBatch(env.DB, ADMIN, batch, 'agent');
  assert.equal(saved.ok, true);
  if (!saved.ok) return;

  const adminKey = await agentKeyFor(MASTER_KEY, String(ADMIN));
  const otherKey = await agentKeyFor(MASTER_KEY, String(OTHER_ADMIN));

  const runsRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'authdiff_list_runs', arguments: { limit: 5 } } }, { authorization: `Bearer ${adminKey}` }),
    env,
    ctx,
    {},
  );
  const runsBody = (await runsRes.json()) as { result: { structuredContent: { runs: { id: string }[] } } };
  assert.equal(runsBody.result.structuredContent.runs.length, 1);
  assert.equal(runsBody.result.structuredContent.runs[0]?.id, saved.runId);

  const findingsRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'authdiff_get_findings', arguments: { run_id: saved.runId } } }, { authorization: `Bearer ${adminKey}` }),
    env,
    ctx,
    {},
  );
  const findingsBody = (await findingsRes.json()) as { result: { structuredContent: { findings: { verdict: string; owasp: string }[] } } };
  assert.equal(findingsBody.result.structuredContent.findings[0]?.verdict, 'BOLA_CONFIRMED');
  assert.equal(findingsBody.result.structuredContent.findings[0]?.owasp, 'API1:2023');

  // Another admin's MCP key cannot read ADMIN's run
  const isolatedRes = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'authdiff_get_findings', arguments: { run_id: saved.runId } } }, { authorization: `Bearer ${otherKey}` }),
    env,
    ctx,
    {},
  );
  const isolatedBody = (await isolatedRes.json()) as { result?: { isError?: boolean; content: { text: string }[] } };
  assert.equal(isolatedBody.result?.isError, true);
  assert.equal(isolatedBody.result?.content[0]?.text, 'Run not found.');
  assert.ok(!JSON.stringify(isolatedBody).includes('BOLA_CONFIRMED'), 'no finding leaks to another admin');

  // A bad argument is a tool error too; an unknown tool is a protocol error
  const badArg = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 13, method: 'tools/call', params: { name: 'authdiff_list_runs', arguments: { limit: 99 } } }, { authorization: `Bearer ${adminKey}` }),
    env,
    ctx,
    {},
  );
  const badArgBody = (await badArg.json()) as { result?: { isError?: boolean } };
  assert.equal(badArgBody.result?.isError, true);

  const unknown = await mcp(
    rpcReq({ jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'authdiff_fetch_target', arguments: {} } }, { authorization: `Bearer ${adminKey}` }),
    env,
    ctx,
    {},
  );
  const unknownBody = (await unknown.json()) as { error?: { code: number } };
  assert.equal(unknownBody.error?.code, -32602);
});

test('mcp: authdiff_compare_runs reports the fixed BOLA, orders by date, and never crosses admins', async () => {
  const { d1, env, ctx } = makeEnv([HOST]);
  const rec = (role: string, o: Record<string, unknown> = {}) => ({
    req: 'b1', method: 'GET', url: `http://${HOST}/rest/basket/1`, path_template: '/rest/basket/{id}', owner: 'user_a', role,
    status: 200, body_len: 120, json_keys: ['data.id'], body_sha256: 'a'.repeat(64), denied_hint: false, sensitive_keys: [], ...o,
  });
  const batch = (records: unknown[]) => JSON.stringify({ version: 1, agent: 'authdiff-agent/1.0', label: 'lab', roles: ['user_a', 'user_b'], records });
  const first = await processBatch(env.DB, ADMIN, batch([rec('user_a'), rec('user_b')]), 'agent');
  const second = await processBatch(env.DB, ADMIN, batch([rec('user_a'), rec('user_b', { status: 403, body_len: 30, json_keys: ['error'], body_sha256: 'd'.repeat(64) })]), 'agent');
  assert.ok(first.ok && second.ok);
  if (!first.ok || !second.ok) return;
  d1.exec('UPDATE ad_runs SET created_at = 100 WHERE id = ?', first.runId);
  d1.exec('UPDATE ad_runs SET created_at = 200 WHERE id = ?', second.runId);

  const call = async (key: string, args: Record<string, unknown>) => {
    const res = await mcp(rpcReq({ jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'authdiff_compare_runs', arguments: args } }, { authorization: `Bearer ${key}` }), env, ctx, {});
    return (await res.json()) as { result: { isError: boolean; content: { text: string }[]; structuredContent?: Record<string, unknown> } };
  };
  const adminKey = await agentKeyFor(MASTER_KEY, String(ADMIN));
  // the newer run first on purpose: the older one is still the baseline
  const ok = await call(adminKey, { run_a: second.runId, run_b: first.runId });
  const out = ok.result.structuredContent as { baseline_run: string; retest_run: string; summary: Record<string, number>; fixed: { before: string; after: string; role: string }[] };
  assert.equal(out.baseline_run, first.runId);
  assert.equal(out.retest_run, second.runId);
  assert.deepEqual(out.summary, { fixed: 1, new: 0, still_open: 0, not_retested: 0 });
  assert.deepEqual([out.fixed[0]!.role, out.fixed[0]!.before, out.fixed[0]!.after], ['user_b', 'BOLA_CONFIRMED', 'ENFORCED']);
  assert.ok(!JSON.stringify(out).includes('a'.repeat(64)), 'no hash or evidence value in the comparison');

  const otherKey = await agentKeyFor(MASTER_KEY, String(OTHER_ADMIN));
  const other = await call(otherKey, { run_a: first.runId, run_b: second.runId });
  assert.equal(other.result.isError, true);
  assert.equal(other.result.content[0]!.text, 'Run not found.');

  assert.equal((await call(adminKey, { run_a: first.runId, run_b: first.runId })).result.isError, true);
  assert.equal((await call(adminKey, { run_a: 'x', run_b: second.runId })).result.isError, true);
  assert.deepEqual(d1.rows("SELECT result FROM ad_audit WHERE action = 'mcp_compare' ORDER BY id").map((r) => r.result), ['ok', 'NOT_FOUND']);
});

test('adminPage: closed (404) without ACCESS_ADMIN_AUD, verifies Access JWT + email allow-list, escapes HTML', async () => {
  const closed = makeEnv([HOST], { ACCESS_TEAM_DOMAIN: 'team.cloudflareaccess.com', ACCESS_AUD: 'pin-aud', ACCESS_ADMIN_AUD: '' });
  assert.equal((await adminPage(new Request('https://w.example/m/authdiff/admin'), closed.env, closed.ctx, {})).status, 404);

  const teamDomain = 'authdiff-admin-test.cloudflareaccess.com';
  const adminAud = 'authdiff-admin-aud';
  const { jwt, jwks } = await makeSignedAccessJwt(teamDomain, adminAud, 'owner+<tag>@example.com');
  const prevFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request) => {
    const u = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
    if (u === `https://${teamDomain}/cdn-cgi/access/certs`) {
      return new Response(JSON.stringify(jwks), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  try {
    const open = makeEnv([HOST], {
      ACCESS_TEAM_DOMAIN: teamDomain,
      ACCESS_ADMIN_AUD: adminAud,
      ACCESS_ADMIN_EMAILS: 'owner+<tag>@example.com',
    });
    open.d1.exec(
      'INSERT INTO ad_runs (id, admin_id, label, target_hosts, agent, roles_json, counts_json, cells_json, source, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      'run000000001', ADMIN, 'lab run', HOST, 'test', '[]',
      JSON.stringify({ BOLA_CONFIRMED: 2, BFLA: 2, VERB_BYPASS: 1, BOLA_LIKELY: 1, FIELD_LEAK: 2, ENFORCED: 3 }),
      '[]', 'agent', 1,
    );
    assert.equal((await adminPage(new Request('https://w.example/m/authdiff/admin'), open.env, open.ctx, {})).status, 401);

    const okRes = await adminPage(
      new Request('https://w.example/m/authdiff/admin', { headers: { 'cf-access-jwt-assertion': jwt } }),
      open.env,
      open.ctx,
      {},
    );
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('cache-control'), 'no-store');
    assert.match(okRes.headers.get('content-security-policy') ?? '', /default-src 'none'/);
    const html = await okRes.text();
    assert.ok(html.includes('owner+&lt;tag&gt;@example.com'));
    assert.ok(!html.includes('owner+<tag>@example.com'));
    assert.ok(html.includes(HOST));
    // Verdict totals come from the stored verdict counts (BOLA/BFLA/verb = 5, likely/leak = 3, enforced = 3).
    assert.match(html, /<b>5<\/b><span class="muted">BOLA \/ BFLA \/ Verb/);
    assert.match(html, /<b>3<\/b><span class="muted">Likely \/ Field Leak/);
    assert.match(html, /<b>3<\/b><span class="muted">Enforced/);
    assert.match(html, /<td class="num red">5<\/td>/);

    const denied = makeEnv([HOST], {
      ACCESS_TEAM_DOMAIN: teamDomain,
      ACCESS_ADMIN_AUD: adminAud,
      ACCESS_ADMIN_EMAILS: 'other@example.com',
    });
    const deniedRes = await adminPage(
      new Request('https://w.example/m/authdiff/admin', { headers: { 'cf-access-jwt-assertion': jwt } }),
      denied.env,
      denied.ctx,
      {},
    );
    assert.equal(deniedRes.status, 403);
  } finally {
    globalThis.fetch = prevFetch;
  }
});
