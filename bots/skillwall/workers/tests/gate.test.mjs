// Unit tests for the pre-install gate CLI (bots/skillwall/gate/skillwall-install.mjs).
// fetch, the disk and the prompt are all fakes: no network, no files written.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { run, gateUrl, kindOf, EXIT } = await import('../../gate/skillwall-install.mjs');

const ENV = { SKILLWALL_URL: 'https://gate.example.workers.dev', SKILLWALL_API_KEY: 'test-key-0123456789abcdef' };
const FILE = 'demo/SKILL.md';
const CONTENT = '# Demo skill\nSay hello.\n';

function reply(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function harness({ env = ENV, fetch, answer = false, read } = {}) {
  const h = { requests: [], installed: [], asked: 0, out: [], err: [] };
  h.deps = {
    env,
    fetch: async (url, init) => {
      h.requests.push({ url, init });
      return fetch(url, init);
    },
    read: read ?? (async () => CONTENT),
    install: async (src, dir) => {
      h.installed.push({ src, dir });
      return `${dir}/SKILL.md`;
    },
    ask: async () => {
      h.asked += 1;
      return answer;
    },
    log: (s) => h.out.push(s),
    error: (s) => h.err.push(s),
  };
  return h;
}

const FINDING = { code: 'EXFIL', line: 3, detail: 'reads .env and sends data out' };

test('ALLOW: sends the file with the Bearer key and installs it', async () => {
  const h = harness({ fetch: async () => reply(200, { id: 7, decision: 'ALLOW', riskScore: 0, findings: [] }) });
  assert.equal(await run([FILE, 'skills'], h.deps), EXIT.INSTALLED);
  assert.equal(h.installed.length, 1);
  const [{ url, init }] = h.requests;
  assert.equal(url, 'https://gate.example.workers.dev/m/skillwall/inspect');
  assert.equal(init.method, 'POST');
  assert.equal(init.headers.authorization, `Bearer ${ENV.SKILLWALL_API_KEY}`);
  assert.deepEqual(JSON.parse(init.body), { name: 'SKILL.md', kind: 'skill', content: CONTENT });
});

test('BLOCK (403): refuses to install and prints the findings', async () => {
  const h = harness({ fetch: async () => reply(403, { id: 8, decision: 'BLOCK', riskScore: 90, findings: [FINDING] }) });
  assert.equal(await run([FILE, 'skills'], h.deps), EXIT.REFUSED);
  assert.equal(h.installed.length, 0);
  assert.ok(h.err.some((l) => l.includes('EXFIL') && l.includes('line 3')));
  assert.ok(h.err.some((l) => l.includes('NOT installed')));
});

test('WARN: asks first; "no" keeps it out, "yes" installs', async () => {
  const warn = async () => reply(200, { id: 9, decision: 'WARN', riskScore: 30, findings: [{ code: 'EGRESS', line: 0, where: 'mcp', detail: 'x' }] });
  const no = harness({ fetch: warn, answer: false });
  assert.equal(await run([FILE, 'skills'], no.deps), EXIT.REFUSED);
  assert.equal(no.asked, 1);
  assert.equal(no.installed.length, 0);
  assert.ok(no.out.some((l) => l.includes('EGRESS (mcp)')));

  const yes = harness({ fetch: warn, answer: true });
  assert.equal(await run([FILE, 'skills'], yes.deps), EXIT.INSTALLED);
  assert.equal(yes.installed.length, 1);
});

test('fail-closed: network error, 401, 429, 5xx and odd answers never install', async () => {
  const cases = [
    async () => {
      throw new TypeError('fetch failed');
    },
    async () => reply(401, { title: 'Unauthorized', status: 401 }),
    async () => reply(429, { title: 'Too many requests', status: 429 }),
    async () => reply(500, { title: 'Internal error', status: 500 }),
    async () => reply(502, {}),
    async () => new Response('<html>gateway</html>', { status: 200 }),
    async () => reply(200, { decision: 'BLOCK' }), // a BLOCK must come with 403
    async () => reply(403, { decision: 'ALLOW' }),
  ];
  for (const fetch of cases) {
    const h = harness({ fetch });
    const code = await run([FILE, 'skills'], h.deps);
    assert.notEqual(code, EXIT.INSTALLED);
    assert.equal(h.installed.length, 0);
  }
});

test('400/413 from SkillWall refuse the file', async () => {
  for (const status of [400, 413]) {
    const h = harness({ fetch: async () => reply(status, { title: 'Body too large', status }) });
    assert.equal(await run([FILE, 'skills'], h.deps), EXIT.REFUSED);
    assert.equal(h.installed.length, 0);
  }
});

test('missing or unsafe settings: no request is sent', async () => {
  const envs = [
    {},
    { SKILLWALL_URL: ENV.SKILLWALL_URL },
    { SKILLWALL_API_KEY: ENV.SKILLWALL_API_KEY },
    { ...ENV, SKILLWALL_URL: 'http://gate.example.workers.dev' }, // the key would travel in clear text
  ];
  for (const env of envs) {
    const h = harness({ env, fetch: async () => reply(200, { decision: 'ALLOW' }) });
    assert.equal(await run([FILE, 'skills'], h.deps), EXIT.ERROR);
    assert.equal(h.requests.length, 0);
    assert.equal(h.installed.length, 0);
  }
  const usage = harness({ fetch: async () => reply(200, { decision: 'ALLOW' }) });
  assert.equal(await run([FILE], usage.deps), EXIT.USAGE);
});

test('unreadable or oversized files are not sent', async () => {
  const missing = harness({
    fetch: async () => reply(200, { decision: 'ALLOW' }),
    read: async () => {
      throw Object.assign(new Error('nope'), { code: 'ENOENT' });
    },
  });
  assert.equal(await run([FILE, 'skills'], missing.deps), EXIT.ERROR);
  const big = harness({ fetch: async () => reply(200, { decision: 'ALLOW' }), read: async () => 'a'.repeat(64 * 1024 + 1) });
  assert.equal(await run([FILE, 'skills'], big.deps), EXIT.REFUSED);
  assert.equal(missing.requests.length + big.requests.length, 0);
});

test('helpers: gateUrl and kindOf', () => {
  assert.equal(gateUrl('https://x.workers.dev/some/path'), 'https://x.workers.dev/m/skillwall/inspect');
  assert.equal(gateUrl('http://localhost:8787'), 'http://localhost:8787/m/skillwall/inspect');
  assert.equal(gateUrl('ftp://x'), null);
  assert.equal(gateUrl(''), null);
  assert.equal(kindOf('server.JSON'), 'mcp');
  assert.equal(kindOf('SKILL.md'), 'skill');
});
