import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage, TelegramError, type TaskContext } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import {
  analyzeCloaking,
  buildCidrBundle,
  buildPostureMarkdown,
  DEFAULT_CF_IPV4,
  DEFAULT_CF_IPV6,
  generateOriginFirewall,
  isCloudflareIp,
  lintFirewallConfig,
  normalizeDomain,
} from '../analyzer';
import originShield, { sendAlert } from '../module';

test('origin-shield: normalizeDomain accepts public hostnames and rejects private/IP/URL targets', () => {
  assert.equal(normalizeDomain('App.Example.COM.'), 'app.example.com');
  assert.throws(() => normalizeDomain(''), /public domain/);
  assert.throws(() => normalizeDomain('127.0.0.1'), /IP literals/);
  assert.throws(() => normalizeDomain('10.0.0.5'), /IP literals/);
  assert.throws(() => normalizeDomain('localhost'), /Invalid domain|Private/);
  assert.throws(() => normalizeDomain('printer.internal'), /Private/);
  assert.throws(() => normalizeDomain('https://example.com/path'), /bare public domain/);
  assert.throws(() => normalizeDomain('*.example.com'), /bare public domain/);
});

test('origin-shield: isCloudflareIp distinguishes official Cloudflare edge CIDRs from exposed origin IPs', () => {
  assert.equal(isCloudflareIp('104.16.132.229'), true);
  assert.equal(isCloudflareIp('2606:4700::6810:84e5'), true);
  assert.equal(isCloudflareIp('203.0.113.42'), false);
  assert.equal(isCloudflareIp('192.168.1.10'), false);
});

test('origin-shield: analyzeCloaking detects exposed origin IP, SPF leak, missing CF-Ray & HSTS', () => {
  const exposed = analyzeCloaking(
    'vuln.example.com',
    {
      a: ['203.0.113.50'],
      aaaa: [],
      cname: [],
      mx: ['10 mail.vuln.example.com'],
      txt: ['v=spf1 ip4:203.0.113.50 +all'],
      caa: [],
    },
    { status: 200, cfRay: null, server: 'nginx', hsts: null, xcto: null, altSvc: null },
  );
  assert.equal(exposed.cloaked, false);
  assert.ok(exposed.score < 30);
  assert.ok(exposed.findings.some((f) => f.code === 'OS-001' && f.severity === 'CRITICAL'));
  assert.ok(exposed.findings.some((f) => f.code === 'OS-003'));
  assert.ok(exposed.findings.some((f) => f.code === 'OS-004'));
  assert.ok(exposed.findings.some((f) => f.code === 'OS-006'));

  const cloaked = analyzeCloaking(
    'safe.example.com',
    {
      a: ['104.16.132.229'],
      aaaa: ['2606:4700::6810:84e5'],
      cname: [],
      mx: ['10 route1.mx.cloudflare.net'],
      txt: ['v=spf1 include:_spf.mx.cloudflare.net -all'],
      caa: ['0 issue "letsencrypt.org"'],
    },
    {
      status: 200,
      cfRay: '8f1234abcd-IST',
      server: 'cloudflare',
      hsts: 'max-age=31536000; includeSubDomains',
      xcto: 'nosniff',
      altSvc: 'h3=":443"',
    },
  );
  assert.equal(cloaked.cloaked, true);
  assert.equal(cloaked.score, 100);
  assert.equal(cloaked.grade, 'A');
  assert.equal(cloaked.findings.length, 0);
});

test('origin-shield: generateOriginFirewall produces Cloudflare-only UFW, nftables, and Nginx mTLS configs', () => {
  const cidrs = { ipv4: DEFAULT_CF_IPV4, ipv6: DEFAULT_CF_IPV6 };
  const ufw = generateOriginFirewall('ufw', 'shop.example.com', cidrs);
  assert.match(ufw, /ufw default deny incoming/);
  assert.match(ufw, /173\.245\.48\.0\/20/);

  const nft = generateOriginFirewall('nftables', 'shop.example.com', cidrs);
  assert.match(nft, /policy drop/);
  assert.match(nft, /ip saddr @cf_ipv4 tcp dport 443 accept/);

  const nginx = generateOriginFirewall('nginx', 'shop.example.com', cidrs);
  assert.match(nginx, /real_ip_header CF-Connecting-IP;/);
  assert.match(nginx, /ssl_verify_client on;/);
  assert.match(nginx, /deny all;/);
});

test('origin-shield: lintFirewallConfig flags WAF bypass, X-Forwarded-For spoofing, and missing mTLS', () => {
  const bad = [
    'ufw allow 80/tcp',
    'ufw allow 443/tcp',
    'ufw allow 22/tcp',
    'server {',
    '  listen 443 ssl;',
    '  real_ip_header X-Forwarded-For;',
    '}',
  ].join('\n');
  const res = lintFirewallConfig(bad);
  assert.equal(res.risk, 'CRITICAL');
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('FW-001'));
  assert.ok(codes.has('FW-002'));
  assert.ok(codes.has('FW-003'));
  assert.ok(codes.has('FW-006'));

  const good = [
    'ufw default deny incoming',
    'ufw allow proto tcp from 104.16.0.0/13 to any port 443',
  ].join('\n');
  assert.equal(lintFirewallConfig(good).risk, 'CLEAN');
});

test('origin-shield: /allow and /audit enforce ownerOnly and fail-closed allow-list', async () => {
  const bot = createBot([basics, originShield]);
  const { core, api } = fakeCore();
  const botCore = {
    ...core,
    bot,
    env: {
      ...core.env,
      ADMIN_CHAT_IDS: '999',
      CACHE: { async get() { return null; }, async put() {} } as unknown as KVNamespace,
    },
  };

  const asUser = (text: string, id: number) =>
    fakeMessage(text, { from: { id, is_bot: false, first_name: 'Tester' }, chat: { id, type: 'private' } });

  // Non-admin (userId=1) is refused
  await handleMessage(bot.registry, asUser('/allow add example.com', 1), botCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /admins/i);

  // Admin trying to audit non-allow-listed domain fails closed
  await handleMessage(bot.registry, asUser('/audit unapproved.example.com', 999), botCore);
  assert.match(String(api.sent()[1]?.text ?? ''), /fail-closed|not in the authorized allow-list/i);

  // Public /lintfw works and escapes HTML
  await handleMessage(bot.registry, asUser('/lintfw ufw allow 443/tcp # <script>', 1), botCore);
  const lintMsg = String(api.sent()[2]?.text ?? '');
  assert.match(lintMsg, /CRITICAL/);
  assert.equal(/<script>/.test(lintMsg), false);
});

test('origin-shield: forget deletes all user-owned rows across tables', async () => {
  const { db } = fakeCore();
  await originShield.forget?.(db as unknown as D1Database, 77);
  const sqls = db.statements.map((s) => s.sql).join('\n');
  assert.match(sqls, /DELETE FROM os_domains/);
  assert.match(sqls, /DELETE FROM os_audits/);
  assert.match(sqls, /DELETE FROM os_audit_log/);
});

test('origin-shield: buildCidrBundle and buildPostureMarkdown produce deterministic sanitized output', async () => {
  const b1 = await buildCidrBundle(DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, 100);
  const b2 = await buildCidrBundle([...DEFAULT_CF_IPV4].reverse(), DEFAULT_CF_IPV6, 100);
  assert.equal(b1.sha256, b2.sha256);

  const report = analyzeCloaking(
    'app.example.com',
    { a: ['203.0.113.10'], aaaa: [], cname: [], mx: [], txt: [], caa: [] },
    { status: 200, cfRay: null, server: 'nginx', hsts: null, xcto: null, altSvc: null },
  );
  const md = buildPostureMarkdown(report, b1.sha256);
  assert.match(md, /Origin Shield Posture Report — app\.example\.com/);
  assert.match(md, /OS-001/);
});

test('origin-shield: sendAlert notifies admins and requeues on Telegram 429 flood control', async () => {
  const sent: number[] = [];
  const queued: { delay?: number; cursor?: number }[] = [];
  let tripped = false;
  const ctx = {
    env: { ADMIN_CHAT_IDS: '10,20' },
    api: {
      sendMessage: async (p: { chat_id: number }) => {
        if (p.chat_id === 20 && !tripped) {
          tripped = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 5);
        }
        sent.push(p.chat_id);
      },
    },
    enqueue: async (_name: string, input: { cursor?: number }, opts?: { delay?: number }) => {
      queued.push({ delay: opts?.delay, cursor: input.cursor });
    },
  } as unknown as TaskContext;

  await sendAlert({ kind: 'cloaking_regression', domain: 'app.example.com', score: 40, grade: 'D' }, ctx);
  assert.deepEqual(sent, [10]);
  assert.deepEqual(queued, [{ delay: 5, cursor: 1 }]);
});
