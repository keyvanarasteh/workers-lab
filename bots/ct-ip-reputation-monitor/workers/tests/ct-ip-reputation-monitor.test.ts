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

  for (const bad of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '192.0.2.1', '224.0.0.1', '240.0.0.1', '::1', 'fe80::1', 'fc00::1', '2001:db8::1', '1:2']) {
    assert.throws(() => validatePublicIp(bad), /invalid|private|loopback|reserved/i, `should reject ${bad}`);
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
        bind(...binds: unknown[]) {
          return {
            async all() {
              const added = binds.filter((_value, index) => index % 10 === 3).filter((sub) => {
                if (seen.has(String(sub))) return false;
                seen.add(String(sub));
                return true;
              });
              return { results: added.map((subdomain) => ({ subdomain })) };
            },
            async first() { return { id: 1 }; },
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

test('ct-ip-reputation-monitor: quota is atomic and scoped by user and UTC day', async () => {
  const counts = new Map<string, number>([
    ['42:2026-12-16', 7],
    ['43:2026-12-16', 3],
    ['42:2026-12-17', 12],
  ]);
  const mockDb = {
    prepare(_sql: string) {
      return { bind(...binds: unknown[]) {
        return { async first() {
          const key = `${binds[0]}:${binds[1]}`;
          const count = counts.get(key) ?? 0;
          if (count >= DAILY_IP_QUOTA) return null;
          counts.set(key, count + 1);
          return { count: count + 1 };
        } };
      } };
    },
  } as unknown as D1Database;
  assert.deepEqual(await consumeDailyIpQuota(mockDb, 42, '2026-12-16'), { used: 8, remaining: 12 });
  assert.deepEqual(await consumeDailyIpQuota(mockDb, 43, '2026-12-16'), { used: 4, remaining: 16 });
  assert.deepEqual(await consumeDailyIpQuota(mockDb, 42, '2026-12-17'), { used: 13, remaining: 7 });
  assert.equal(counts.get('42:2026-12-16'), 8);
  assert.equal(counts.get('43:2026-12-16'), 4);
  assert.equal(counts.get('42:2026-12-17'), 13);
  for (let i = 0; i < DAILY_IP_QUOTA - 8; i++) await consumeDailyIpQuota(mockDb, 42, '2026-12-16');
  assert.equal(counts.get('42:2026-12-16'), DAILY_IP_QUOTA);
  assert.equal(counts.get('43:2026-12-16'), 4, 'another user keeps an independent daily count');
  assert.equal(counts.get('42:2026-12-17'), 13, 'the next UTC day keeps an independent count');
  await assert.rejects(() => consumeDailyIpQuota(mockDb, 42, '2026-12-16'), /quota exceeded/i);
});

test('ct-ip-reputation-monitor: an unavailable RDAP lookup refunds the reserved quota', async () => {
  const bot = createBot([basics, ctModule]);
  const { core, api } = fakeCore();
  const statements: Array<{ sql: string; binds: unknown[] }> = [];
  let cacheWrites = 0;
  const mockDb = {
    prepare(sql: string) {
      return { bind(...binds: unknown[]) {
        return {
          async first() { return sql.includes('INSERT INTO ct_ip_quotas') ? { count: 1 } : null; },
          async run() { statements.push({ sql, binds }); return { meta: { changes: 1 } }; },
        };
      } };
    },
  } as unknown as D1Database;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response('{}', { status: 503 })) as typeof fetch;

  try {
    await handleMessage(bot.registry, fakeMessage('/ip 1.1.1.1'), {
      ...core,
      bot,
      env: { ...core.env, DB: mockDb, CACHE: { get: async () => null, put: async () => { cacheWrites++; } } as unknown as KVNamespace },
    });
    assert.ok(statements.some((statement) => statement.sql.includes('count = MAX(0, count - 1)') && statement.binds[0] === 42));
    assert.ok(!statements.some((statement) => statement.sql.includes('INSERT INTO ct_ip_lookups')));
    assert.equal(cacheWrites, 0, 'an unavailable RDAP report is not cached');
    assert.match(String(api.sent()[0]?.text ?? ''), /quota was refunded/i);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('ct-ip-reputation-monitor: RDAP parser, HTML-escaped alert, and forget wipe', async () => {
  const rep = parseRdapResponse('1.1.1.1', 4, { name: 'APNIC-LABS', country: 'AU', handle: 'NET-1-1-1-0', startAddress: '1.1.1.0', endAddress: '1.1.1.255' });
  assert.equal(rep.verdict, 'unknown');
  assert.equal(rep.org, 'APNIC-LABS');

  const sent: Record<string, unknown>[] = [];
  const taskCtx = {
    env: { DB: { prepare: () => ({ bind: () => ({ first: async () => ({ id: 123 }) }) }) } },
    api: { sendMessage: async (p: Record<string, unknown>) => void sent.push(p) },
    enqueue: async () => {},
  } as unknown as TaskContext;

  const longRootDomain = `${'r'.repeat(60)}.org`;
  await sendCtAlert({ chatId: 42, rootDomain: longRootDomain, rootDomainId: 123, subdomains: ['<b>x</b>.example.org'] }, taskCtx);
  assert.match(String(sent[0]?.text ?? ''), /&lt;b&gt;x&lt;\/b&gt;\.example\.org/);
  const alertKeyboard = sent[0]?.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> };
  assert.equal(alertKeyboard.inline_keyboard[0]?.[0]?.callback_data, 'ct:ackdom:123');
  assert.ok(alertKeyboard.inline_keyboard[0]?.[0]?.callback_data.length <= 64);

  const statements: Array<{ sql: string; binds: unknown[] }> = [];
  const rows: Array<{ table: string; ownerId: number; chatId?: number }> = [
    ...['ct_subdomains', 'ct_domains'].flatMap((table) => [
      { table, ownerId: 42, chatId: 42 }, { table, ownerId: 42, chatId: -10042 }, { table, ownerId: 43, chatId: -10043 },
    ]),
    ...['ct_ip_quotas', 'ct_ip_lookups'].flatMap((table) => [{ table, ownerId: 42 }, { table, ownerId: 43 }]),
  ];
  const db = {
    prepare(sql: string) { return { bind(...binds: unknown[]) { return { async run() {
      statements.push({ sql, binds });
      const table = /DELETE FROM (\w+)/.exec(sql)?.[1];
      if (table) {
        const ownerColumn = 'ownerId';
        for (let i = rows.length - 1; i >= 0; i--) {
          const row = rows[i];
          if (row?.table === table && (row[ownerColumn] === binds[0] || (binds.length > 1 && row.chatId !== undefined && row.chatId === binds[1]) || (!table.startsWith('ct_ip_') && row.chatId === binds[0]))) rows.splice(i, 1);
        }
      }
    } }; } }; },
    async batch(items: Array<{ run: () => Promise<void> }>) { await Promise.all(items.map((item) => item.run())); },
  };
  await ctModule.forget?.(db as unknown as D1Database, 42);
  for (const tbl of ['ct_subdomains', 'ct_domains', 'ct_ip_quotas', 'ct_ip_lookups']) {
    assert.ok(statements.some((s) => s.sql.includes(`DELETE FROM ${tbl}`) && s.binds[0] === 42), `missing forget for ${tbl}`);
  }
  assert.ok(statements.every((s) => s.binds[0] === 42), 'forget must not delete another user\'s data');
  assert.equal(rows.filter((row) => row.ownerId === 42).length, 0, 'forget must delete the requesting user\'s rows');
  assert.equal(rows.filter((row) => row.ownerId === 42).length, 0, 'forget must delete the requesting owner\'s private and group rows');
  assert.equal(rows.filter((row) => row.ownerId === 43).length, 4, 'forget must preserve another user\'s rows');
});

test('ct-ip-reputation-monitor: forget during a CT fetch prevents rows and queued alerts from returning', async () => {
  const { core } = fakeCore();
  let domainExists = true;
  let resolveFetchStarted!: () => void;
  let releaseFetch!: () => void;
  const fetchStarted = new Promise<void>((resolve) => { resolveFetchStarted = resolve; });
  const fetchGate = new Promise<void>((resolve) => { releaseFetch = resolve; });
  const queued: unknown[] = [];
  let inserted = false;
  const mockDb = {
    prepare(sql: string) {
      return { bind(...binds: unknown[]) {
        return {
          async first() { return domainExists ? { id: 1, owner_user_id: 42 } : null; },
          async all() { inserted ||= domainExists; return { results: domainExists ? [{ subdomain: 'late.example.org' }] : [] }; },
          async run() { if (sql.includes('DELETE FROM ct_domains')) domainExists = false; },
        };
      } };
    },
    async batch(items: Array<{ run: () => Promise<void> }>) { await Promise.all(items.map((item) => item.run())); },
  } as unknown as D1Database;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    resolveFetchStarted();
    await fetchGate;
    return Response.json([{ name_value: 'late.example.org', issuer_name: 'test' }]);
  }) as typeof fetch;

  try {
    const scan = syncDomainCt({ ...core, env: { ...core.env, DB: mockDb }, enqueue: async (_name, payload) => { queued.push(payload); } }, 42, 'example.org');
    await fetchStarted;
    await ctModule.forget?.(mockDb, 42);
    releaseFetch();
    const result = await scan;
    assert.deepEqual(result.added, []);
    assert.equal(inserted, false);
    assert.equal(queued.length, 0);
  } finally {
    releaseFetch();
    globalThis.fetch = realFetch;
  }

  const sent: Record<string, unknown>[] = [];
  const staleAlertContext = {
    env: { DB: { prepare: () => ({ bind: () => ({ first: async () => null }) }) } },
    api: { sendMessage: async (p: Record<string, unknown>) => void sent.push(p) },
    enqueue: async () => {},
  } as unknown as TaskContext;
  await sendCtAlert({ chatId: 42, rootDomain: 'example.org', rootDomainId: 1, subdomains: ['late.example.org'] }, staleAlertContext);
  assert.equal(sent.length, 0, 'a queued alert for an erased domain is discarded');
});
