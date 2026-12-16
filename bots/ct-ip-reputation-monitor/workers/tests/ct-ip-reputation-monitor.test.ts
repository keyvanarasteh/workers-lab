import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage, type TaskContext } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import { normalizeRootDomain, parseCrtShEntries, parseRdapResponse, validatePublicIp } from '../ct';
import ctModule, { consumeDailyIpQuota, DAILY_IP_QUOTA, sendCtAlert, syncDomainCt } from '../module';

test('ct-ip-reputation-monitor: validates root domains and rejects private/loopback IPv4 & IPv6', () => {
  assert.equal(normalizeRootDomain('HTTPS://Example.Org/path'), 'example.org');
  assert.throws(() => normalizeRootDomain('localhost'));
  assert.throws(() => normalizeRootDomain('not-a-domain'));

  assert.deepEqual(validatePublicIp('1.1.1.1'), { ip: '1.1.1.1', version: 4 });
  assert.deepEqual(validatePublicIp('2606:4700:4700::1111'), { ip: '2606:4700:4700::1111', version: 6 });

  for (const bad of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '::1', 'fe80::1', 'fc00::1']) {
    assert.throws(() => validatePublicIp(bad), /private|loopback|reserved/i, `should reject ${bad}`);
  }
});

test('ct-ip-reputation-monitor: parseCrtShEntries filters strictly to root domain and deduplicates', () => {
  const sample = [
    { name_value: '*.api.example.org\nwww.example.org\nevil.org', issuer_name: 'LetsEncrypt' },
    { name_value: 'api.example.org', issuer_name: 'DigiCert' },
  ];
  const parsed = parseCrtShEntries(sample, 'example.org');
  assert.deepEqual(parsed.map((x) => x.subdomain), ['api.example.org', 'www.example.org']);
});

test('ct-ip-reputation-monitor: refuses non-admin /domain and refuses /scan for non-allow-listed domain', async () => {
  const bot = createBot([basics, ctModule]);
  const { core, api } = fakeCore();
  const nonAdminCore = { ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '999' } };
  await handleMessage(bot.registry, fakeMessage('/domain add example.org'), nonAdminCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /admin|owner/i);

  const mockDb = {
    prepare() {
      return {
        bind() {
          return {
            async all() { return { results: [{ root_domain: 'allowed.example' }] }; },
            async first() { return null; },
            async run() { return { meta: { changes: 0 } }; },
          };
        },
      };
    },
  } as unknown as D1Database;

  const adminCore = { ...core, bot, env: { ...core.env, DB: mockDb, ADMIN_CHAT_IDS: '42' } };
  await handleMessage(bot.registry, fakeMessage('/scan unauthorized.example'), adminCore);
  assert.match(String(api.sent()[1]?.text ?? ''), /Refused|not in the allow-listed/i);
});

test('ct-ip-reputation-monitor: syncDomainCt diffs new subdomains and enqueues alert once', async () => {
  const seen = new Set<string>(['old.example.org']);
  const queued: unknown[] = [];
  const { core } = fakeCore();

  const mockDb = {
    prepare() {
      return {
        bind(_chat: number, _root: string, sub: string) {
          return {
            async run() {
              if (seen.has(sub)) return { meta: { changes: 0 } };
              seen.add(sub);
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;

  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => Response.json([
    { name_value: 'old.example.org\nnew-portal.example.org', issuer_name: 'LetsEncrypt' },
  ])) as typeof fetch;

  try {
    const res = await syncDomainCt(
      { ...core, env: { ...core.env, DB: mockDb }, enqueue: async (_n, input) => { queued.push(input); } },
      42,
      'example.org',
    );
    assert.deepEqual(res.added, ['new-portal.example.org']);
    assert.equal(queued.length, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('ct-ip-reputation-monitor: enforces daily per-user IP quota in D1', async () => {
  let count = DAILY_IP_QUOTA - 1;
  const mockDb = {
    prepare(sql: string) {
      return {
        bind(...binds: unknown[]) {
          return {
            async first() { return { count }; },
            async run() {
              if (sql.includes('INSERT INTO ct_ip_quotas')) count = Number(binds[2]);
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;

  const ok = await consumeDailyIpQuota(mockDb, 42, '2026-12-16');
  assert.equal(ok.remaining, 0);
  await assert.rejects(() => consumeDailyIpQuota(mockDb, 42, '2026-12-16'), /quota exceeded/i);
});

test('ct-ip-reputation-monitor: RDAP parser, HTML-escaped alert, and forget wipe', async () => {
  const rep = parseRdapResponse('1.1.1.1', 4, { name: 'APNIC-LABS', country: 'AU', handle: 'NET-1-1-1-0', startAddress: '1.1.1.0', endAddress: '1.1.1.255' });
  assert.equal(rep.verdict, 'clean');
  assert.equal(rep.org, 'APNIC-LABS');

  const sent: Record<string, unknown>[] = [];
  const taskCtx = {
    api: { sendMessage: async (p: Record<string, unknown>) => void sent.push(p) },
    enqueue: async () => {},
  } as unknown as TaskContext;

  await sendCtAlert({ chatId: 42, rootDomain: 'example.org', subdomains: ['<b>x</b>.example.org'] }, taskCtx);
  assert.match(String(sent[0]?.text ?? ''), /&lt;b&gt;x&lt;\/b&gt;\.example\.org/);

  const db = fakeCore().db;
  await ctModule.forget?.(db as unknown as D1Database, 42);
  for (const tbl of ['ct_subdomains', 'ct_domains', 'ct_ip_quotas', 'ct_ip_lookups']) {
    assert.ok(db.statements.some((s) => s.sql.includes(`DELETE FROM ${tbl}`) && s.binds[0] === 42), `missing forget for ${tbl}`);
  }
});
