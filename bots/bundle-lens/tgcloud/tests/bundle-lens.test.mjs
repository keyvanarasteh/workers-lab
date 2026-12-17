import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BotApiError, calls, db, EndpointError, kv, onFetch, queued, reset, sent,
} from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { sha256Hex, utf8Truncate } = await import('../tgcloud/lib/sha256.js');
const {
  hostMatchesRule, isHostInScope, isPublicTarget, normalizeScopeRule, normalizeUrl, validateTargetUrl,
} = await import('../tgcloud/lib/scope.js');
const { analyzeBundle, maskSecret, shannonEntropy, summarizeSourceMap } = await import('../tgcloud/lib/analyzer.js');
const { fetchScopedResource, hashActorId, MAX_BUNDLE_BYTES, scanBundleUrl } = await import('../tgcloud/lib/scanner.js');
const { bot } = await import('../tgcloud/lib/config.js');
const { auditLogs, findings, scopes, targets } = await import('../tgcloud/schema.js');
const { default: summaryEndpoint } = await import('../tgcloud/endpoints/summary.js');
const { default: checkDrift } = await import('../tgcloud/tasks/checkDrift.js');
const { default: scanTarget, runScanTarget } = await import('../tgcloud/tasks/scanTarget.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id, first_name: 'Tester' }, chat: { id, type: 'private' } });
const cb = (data, id = 42) => ({ id: 'cb1', from: { id }, message: { message_id: 10, chat: { id, type: 'private' } }, data });

test('sha256: pure-JS FIPS 180-4 vectors and UTF-8 truncation', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256Hex('ğüşiöç🚀').length, 64);

  const trunc = utf8Truncate('abc🚀def', 7); // 'abc' (3B) + '🚀' (4B) = 7B
  assert.equal(trunc.text, 'abc🚀');
  assert.equal(trunc.bytes, 7);
  assert.equal(trunc.truncated, true);
});

test('scope: pure-JS SSRF protections, wildcards, and fail-closed checks', () => {
  assert.equal(normalizeScopeRule(' APP.Example.COM. '), 'app.example.com');
  assert.equal(normalizeScopeRule('*.example.com'), '*.example.com');
  assert.throws(() => normalizeScopeRule('localhost'), /valid public domain/);
  assert.throws(() => normalizeScopeRule('internal.local'), /private or internal/);
  assert.throws(() => normalizeScopeRule('10.0.0.1'), /valid public domain/);

  assert.equal(isPublicTarget('https://app.example.com/a.js'), true);
  assert.equal(isPublicTarget('http://127.0.0.1/a.js'), false);
  assert.equal(isPublicTarget('http://169.254.169.254/latest/meta-data/'), false);
  const decimalLoopback = String((127 << 24 | 1) >>> 0);
  assert.equal(isPublicTarget(`http://${decimalLoopback}/a.js`), false);
  assert.equal(isPublicTarget('http://0x7f000001/a.js'), false);
  assert.equal(isPublicTarget('http://[::1]/a.js'), false);
  assert.equal(isPublicTarget('http://[::ffff:127.0.0.1]/a.js'), false);
  assert.equal(isPublicTarget('https://user:pass@app.example.com/a.js'), false);

  assert.equal(hostMatchesRule('cdn.example.com', '*.example.com'), true);
  assert.equal(hostMatchesRule('evil-example.com', '*.example.com'), false);
  assert.equal(isHostInScope('app.example.com', []), false);

  assert.throws(() => validateTargetUrl('https://app.example.com/app.js', []), /empty/i);
  assert.throws(() => validateTargetUrl('https://evil.org/app.js', ['app.example.com']), /outside/i);
  assert.equal(
    normalizeUrl('../js/app.js?utm_source=x&b=2&a=1#hash', 'https://app.example.com/sub/page.html'),
    'https://app.example.com/js/app.js?a=1&b=2',
  );
});

test('analyzer: entropy masked secrets (zero raw secret), DOM-XSS sinks, and sourcemap summary', () => {
  const randToken = ['q9Z', '7mK', '4xP', '2vL', '8nR', '5tW', '1yB', '6cF', '3hJ'].join('');
  const awsVal = ['AK', 'IA', '0011223344556677'].join('');
  const ghVal = ['gh', 'p_', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z02A'].join('');
  const slackVal = ['xox', 'b-1111222233', '-4444555566-demoTokenXYZ'].join('');
  const pemHdr = ['---', '--BEGIN ', 'RSA ', 'PRIVATE ', 'KEY---', '--'].join('');

  const h = shannonEntropy(randToken);
  assert.ok(h >= 4.2);
  assert.equal(maskSecret(randToken, h).includes(randToken), false);

  const bundle = [
    `const aws = "${awsVal}";`,
    `const gh = "${ghVal}";`,
    `const sl = "${slackVal}";`,
    `const c = { api_key: "${randToken}" };`,
    `// ${pemHdr}`,
    'el.innerHTML = "<img src=x>" + payload;',
    'eval(userInput);',
    'parent.postMessage(msg, "*");',
    '//# sourceMappingURL=app.js.map',
  ].join('\n');

  const analysis = analyzeBundle(bundle, 'https://app.example.com/static/app.js');
  assert.equal(analysis.secretCount, 5);
  assert.ok(analysis.xssCount >= 3);
  assert.equal(analysis.sourcemapRef?.resolvedUrl, 'https://app.example.com/static/app.js.map');

  const serialized = JSON.stringify(analysis);
  for (const raw of [awsVal, ghVal, slackVal, randToken, pemHdr]) {
    assert.equal(serialized.includes(raw), false);
  }
  const inner = analysis.findings.find((f) => f.ruleId === 'xss_inner_html');
  assert.ok(inner?.maskedPreview.includes('&lt;img'));

  const mapSummary = summarizeSourceMap({
    version: 3,
    sources: ['src/auth.ts'],
    sourcesContent: ['SECRET_SOURCEMAP_CODE'],
  });
  assert.equal(mapSummary?.hasSourcesContent, true);
  assert.equal(JSON.stringify(mapSummary).includes('SECRET_SOURCEMAP_CODE'), false);
});

test('bot: refuses non-admins on all commands and callbacks', async () => {
  for (const cmd of ['/scope list', '/scan https://app.example.com/a.js', '/watch https://app.example.com/a.js', '/unwatch id1', '/targets', '/findings', '/audit']) {
    await bot.message(msg(cmd, 77));
  }
  await bot.callbackQuery(cb('bl:scan:abc', 77));

  const messages = sent().map((m) => m.text);
  assert.equal(messages.length, 8);
  for (const text of messages) assert.match(text, /Admins only/);
  assert.equal(await db.$count(scopes), 0);
});

test('bot: fail-closed when scope is empty and logs denied attempt', async () => {
  await kv.set('admin:ids', [42]);
  await bot.message(msg('/scan https://app.example.com/main.js'));
  await bot.message(msg('/watch https://app.example.com/main.js'));

  assert.match(sent()[0].text, /Scope allow-list is empty/);
  assert.match(sent()[1].text, /Scope allow-list is empty/);
  assert.equal(await db.$count(auditLogs), 2);
});

test('bot: full workflow (/scope, /scan, /watch, /targets, callbacks, rate limit, /findings, /audit, /unwatch)', async () => {
  await kv.set('admin:ids', [42]);
  const rawSecret = ['q9Z', '7mK', '4xP', '2vL', '8nR', '5tW', '1yB', '6cF', '3hJ'].join('');

  onFetch((url) => {
    if (url === 'https://app.example.com/bundle.js') {
      return {
        status: 200,
        body: `const cfg = { api_key: "${rawSecret}" };\nel.innerHTML = "<b>" + x;\n//# sourceMappingURL=bundle.js.map`,
      };
    }
    if (url === 'https://app.example.com/bundle.js.map') {
      return {
        status: 200,
        body: JSON.stringify({ version: 3, sources: ['src/index.ts'], sourcesContent: ['PRIVATE_MAP_CONTENT'] }),
      };
    }
    return undefined;
  });

  await bot.message(msg('/scope add *.example.com'));
  assert.match(sent().at(-1).text, /Added to scope/);

  await bot.message(msg('/scan https://app.example.com/bundle.js'));
  const scanOut = sent().at(-1).text;
  assert.match(scanOut, /BundleLens Passive Scan/);
  assert.match(scanOut, /secret_high_entropy/);
  assert.match(scanOut, /xss_inner_html/);
  assert.match(scanOut, /sourcemap_exposed/);
  assert.equal(scanOut.includes(rawSecret), false);
  assert.equal(scanOut.includes('PRIVATE_MAP_CONTENT'), false);

  await bot.message(msg('/watch https://app.example.com/bundle.js'));
  assert.match(sent().at(-1).text, /Watching target/);

  await bot.message(msg('/targets'));
  const targetsMsg = sent().at(-1);
  assert.match(targetsMsg.text, /app\.example\.com\/bundle\.js/);
  const row = targetsMsg.reply_markup.inline_keyboard[0];
  for (const b of row) assert.ok(Buffer.byteLength(b.callback_data, 'utf8') <= 64);

  const scanCbData = row[0].callback_data;
  const findCbData = row[1].callback_data;
  const rmCbData = row[2].callback_data;

  await bot.callbackQuery(cb(findCbData));
  assert.match(sent().at(-1).text, /Recorded Findings/);

  await bot.callbackQuery(cb(scanCbData));
  assert.match(sent().at(-1).text, /Target ID:/);

  // /scan (1) + /watch (2) + bl:scan (3) -> 4th & 5th succeed, 6th triggers rateLimit (5/60s)
  await bot.message(msg('/scan https://app.example.com/bundle.js'));
  await bot.message(msg('/scan https://app.example.com/bundle.js'));
  await bot.message(msg('/scan https://app.example.com/bundle.js'));
  assert.match(sent().at(-1).text, /rate limit exceeded/i);

  await bot.message(msg('/findings'));
  assert.match(sent().at(-1).text, /Recorded Findings/);

  await bot.message(msg('/audit'));
  const auditText = sent().at(-1).text;
  const expectedActor = hashActorId(42);
  assert.match(auditText, /Recent Audit Log/);
  assert.match(auditText, /u:[a-f0-9]{8}/);
  assert.ok(auditText.includes(expectedActor));
  assert.equal(auditText.includes('u:42'), false);
  const storedAudit = await db.select().from(auditLogs).all();
  assert.ok(storedAudit.every((a) => /^u:[a-f0-9]{8}$/.test(a.actorId)));

  await bot.callbackQuery(cb(rmCbData));
  assert.match(sent().at(-1).text, /Stopped watching target/);
  assert.equal(await db.$count(targets), 0);
});

test('scanner: redirect hop SSRF rejection, 256KB bound, and out-of-scope sourcemap block', async () => {
  onFetch((url) => {
    if (url === 'https://app.example.com/redir.js') {
      return { status: 302, headers: { location: 'http://127.0.0.1/internal.js' }, body: '' };
    }
    if (url === 'https://app.example.com/big.js') {
      return { status: 200, body: 'a'.repeat(MAX_BUNDLE_BYTES + 500) };
    }
    if (url === 'https://app.example.com/extmap.js') {
      return { status: 200, body: 'console.log(1);\n//# sourceMappingURL=https://thirdparty.invalid.org/m.js.map' };
    }
    return undefined;
  });

  await assert.rejects(() => fetchScopedResource('https://app.example.com/redir.js', ['app.example.com']), /SSRF/i);

  const bounded = await fetchScopedResource('https://app.example.com/big.js', ['app.example.com']);
  assert.equal(bounded.bytes, MAX_BUNDLE_BYTES);
  assert.equal(bounded.truncated, true);

  const visited = [];
  const res = await scanBundleUrl('https://app.example.com/extmap.js', ['app.example.com'], async (u) => {
    visited.push(u);
    return {
      ok: true,
      status: 200,
      text: async () => 'console.log(1);\n//# sourceMappingURL=https://thirdparty.invalid.org/m.js.map',
      headers: new Map(),
    };
  });
  assert.equal(res.sourcemapExposed, false);
  assert.ok(res.findings.some((f) => f.ruleId === 'sourcemap_blocked'));
  assert.deepEqual(visited, ['https://app.example.com/extmap.js']);
});

test('tasks: checkDrift batches <=10 enqueues and scanTarget alerts on SHA-256 drift + 429 retry', async () => {
  const now = 1_700_000_000;
  await db.insert(scopes).values({ domain: 'app.example.com', addedBy: 42, createdAt: now }).run();

  const rows = [];
  for (let i = 1; i <= 11; i++) {
    rows.push({
      id: `t${String(i).padStart(2, '0')}`,
      chatId: 42,
      url: `https://app.example.com/b${i}.js`,
      host: 'app.example.com',
      addedBy: 42,
      lastSha256: '0000000000000000000000000000000000000000000000000000000000000000',
      lastSize: 10,
      lastStatus: 200,
      sourcemapUrl: null,
      sourcemapExposed: 0,
      driftCount: 0,
      lastScannedAt: now,
      createdAt: now,
    });
  }
  await db.insert(targets).values(rows).run();

  await checkDrift({});
  assert.equal(queued.length, 10);
  assert.equal(queued[9].name, 'checkDrift');
  assert.deepEqual(queued[9].input, { cursor: 't09' });

  queued.length = 0;
  await checkDrift({ cursor: 't09' });
  assert.equal(queued.length, 2);
  assert.deepEqual(queued.map((q) => q.input.targetId), ['t10', 't11']);

  onFetch(() => ({ status: 200, body: 'el.innerHTML = "<bad>";' }));
  queued.length = 0;

  let failOnce = false;
  await runScanTarget({ targetId: 't01' }, async () => {
    if (!failOnce) {
      failOnce = true;
      const err = new BotApiError('Too Many Requests');
      err.parameters = { retry_after: 11 };
      throw err;
    }
  });
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'scanTarget');
  assert.equal(queued[0].options.delay, 11);

  await scanTarget(queued[0].input);
  assert.match(sent().at(-1).text, /BundleLens SHA-256 Drift Alert/);
});

test('endpoints/summary, /privacy, /forget, and cleanup retention', async () => {
  await kv.set('admin:ids', [42]);
  const now = Math.floor(Date.now() / 1000);

  await db.insert(scopes).values({ domain: 'app.example.com', addedBy: 42, createdAt: now }).run();
  await db.insert(targets).values({
    id: 't1', chatId: 42, url: 'https://app.example.com/a.js', host: 'app.example.com', addedBy: 42,
    lastSha256: 'abc123', lastSize: 10, lastStatus: 200, sourcemapUrl: null, sourcemapExposed: 0, driftCount: 0,
    lastScannedAt: now, createdAt: now,
  }).run();
  await db.insert(findings).values([
    { id: 'f1', targetId: 't1', chatId: 42, url: 'https://app.example.com/a.js', category: 'dom_xss', ruleId: 'xss_eval', severity: 'high', lineNo: 1, maskedPreview: 'eval(x)', createdAt: now - 40 * 86_400 },
    { id: 'f2', targetId: 't1', chatId: 42, url: 'https://app.example.com/a.js', category: 'dom_xss', ruleId: 'xss_eval', severity: 'high', lineNo: 2, maskedPreview: 'eval(y)', createdAt: now },
  ]).run();
  const actorRef = hashActorId(42);
  assert.match(actorRef, /^u:[a-f0-9]{8}$/);
  assert.equal(hashActorId(actorRef), actorRef);
  await db.insert(auditLogs).values([
    { id: 'a1', actorId: actorRef, chatId: 42, action: 'scan', target: 'old', outcome: 'ok', createdAt: now - 40 * 86_400 },
    { id: 'a2', actorId: '42', chatId: 42, action: 'scan', target: 'new', outcome: 'ok', createdAt: now },
  ]).run();
  await bot.message(msg('/audit'));
  const legacyAuditText = sent().at(-1).text;
  assert.ok(legacyAuditText.includes(actorRef));
  assert.equal(legacyAuditText.includes('u:42'), false);

  await assert.rejects(
    () => summaryEndpoint({}, { initData: { user: { id: 77 } } }),
    (err) => err instanceof EndpointError && err.parameters?.code === 'FORBIDDEN',
  );

  const summary = await summaryEndpoint({}, { initData: { user: { id: 42 } } });
  assert.equal(summary.scopeCount, 1);
  assert.equal(summary.targetCount, 1);
  assert.equal(summary.findingCount, 2);

  await cleanup();
  assert.equal(await db.$count(findings), 1);
  assert.equal(await db.$count(auditLogs), 1);

  await bot.message(msg('/privacy'));
  assert.match(sent().at(-1).text, /Raw secret values/);

  await bot.callbackQuery(cb('forget:confirm'));
  assert.match(calls.find(([m]) => m === 'answerCallbackQuery')?.[1]?.text ?? '', /deleted/i);
  assert.equal(await db.$count(scopes), 0);
  assert.equal(await db.$count(targets), 0);
  assert.equal(await db.$count(findings), 0);
  assert.equal(await db.$count(auditLogs), 0);
});

function assertValidTelegramHtml(text) {
  const allowed = new Set(['b', 'strong', 'i', 'em', 'u', 'ins', 's', 'strike', 'del', 'code', 'pre', 'a', 'blockquote', 'tg-spoiler']);
  for (const m of text.matchAll(/<(\/?)([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^>]*)?>/g)) {
    const tag = (m[2] ?? '').toLowerCase();
    assert.ok(allowed.has(tag), `Unsupported Telegram HTML tag <${m[1]}${m[2]}> in: ${text}`);
  }
  const stripped = text.replace(/<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|a|blockquote|tg-spoiler)(?:\s[^>]*)?>/gi, '');
  assert.equal(/[<>]/.test(stripped), false, `Unescaped < or > in Telegram HTML: ${text}`);
}

test('bot: refused /scan and /watch replies emit valid Telegram HTML without double escaping', async () => {
  await kv.set('admin:ids', [42]);

  const refusedInputs = [
    '/scan',
    '/scan https://example.com/app.js',
    '/scan http://127.0.0.1/internal.js',
    '/watch',
    '/watch https://example.com/app.js',
    '/scope add',
    '/scope add localhost',
  ];
  for (const cmd of refusedInputs) {
    await bot.message(msg(cmd));
  }

  await bot.message(msg('/scope add example.com'));
  for (const cmd of ['/scan http://127.0.0.1/internal.js', '/scan https://other.org/app.js', '/scan not-a-url']) {
    await bot.message(msg(cmd));
  }

  const replies = sent().map((m) => String(m.text));
  assert.equal(replies.length, refusedInputs.length + 4);
  for (const reply of replies) {
    assertValidTelegramHtml(reply);
    assert.equal(reply.includes('&amp;'), false, `Double-escaped HTML in: ${reply}`);
  }
});
