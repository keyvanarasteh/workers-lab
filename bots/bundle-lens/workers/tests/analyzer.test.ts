import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeBundle, extractSourceMapRef, maskSecret, shannonEntropy, summarizeSourceMap } from '../analyzer';
import { fetchScopedResource, MAX_BUNDLE_BYTES, scanBundleUrl, type FetchLike } from '../fetcher';
import { hostMatchesRule, isHostInScope, normalizeScopeRule, validateTargetUrl } from '../scope';

test('scope: normalizeScopeRule validates domains and blocks private/internal hosts', () => {
  assert.equal(normalizeScopeRule(' APP.Example.COM. '), 'app.example.com');
  assert.equal(normalizeScopeRule('*.example.com'), '*.example.com');

  assert.throws(() => normalizeScopeRule(''), /1–253/);
  assert.throws(() => normalizeScopeRule('localhost'), /valid public domain/);
  assert.throws(() => normalizeScopeRule('app.local'), /private or internal/);
  assert.throws(() => normalizeScopeRule('svc.internal'), /private or internal/);
  assert.throws(() => normalizeScopeRule('127.0.0.1'), /valid public domain/);
  assert.throws(() => normalizeScopeRule('https://example.com/a.js'), /bare domain/);
  assert.throws(() => normalizeScopeRule('*'), /leading wildcard/);
  assert.throws(() => normalizeScopeRule('*.com'), /valid public domain/);
  assert.throws(() => normalizeScopeRule('foo.*.example.com'), /leading wildcard/);
});

test('scope: wildcard matching and fail-closed validateTargetUrl', () => {
  assert.equal(hostMatchesRule('cdn.example.com', '*.example.com'), true);
  assert.equal(hostMatchesRule('a.b.example.com', '*.example.com'), true);
  assert.equal(hostMatchesRule('example.com', '*.example.com'), false);
  assert.equal(hostMatchesRule('evil-example.com', '*.example.com'), false);
  assert.equal(isHostInScope('app.example.com', []), false);

  assert.throws(() => validateTargetUrl('https://app.example.com/app.js', []), /empty/i);
  assert.throws(() => validateTargetUrl('https://evil.org/app.js', ['app.example.com']), /outside/i);
  assert.throws(() => validateTargetUrl('http://127.0.0.1/app.js', ['127.0.0.1']), /SSRF/i);
  assert.throws(() => validateTargetUrl('https://user:pass@app.example.com/app.js', ['app.example.com']), /credentials/i);

  const ok = validateTargetUrl('https://app.example.com/app.js?utm_source=tg&b=2&a=1#frag', ['*.example.com']);
  assert.equal(ok.url, 'https://app.example.com/app.js?a=1&b=2');
  assert.equal(ok.host, 'app.example.com');
});

test('analyzer: shannonEntropy, maskSecret, and zero-raw-secret guarantee', () => {
  assert.equal(shannonEntropy('aaaaaaaaaaaaaaaaaaaaaaaa'), 0);
  const randToken = ['q9Z', '7mK', '4xP', '2vL', '8nR', '5tW', '1yB', '6cF', '3hJ'].join('');
  const h = shannonEntropy(randToken);
  assert.ok(h >= 4.2, `Expected entropy >= 4.2, got ${h}`);

  const masked = maskSecret(randToken, h);
  assert.ok(masked.startsWith('q9Z7…hJ'));
  assert.equal(masked.includes(randToken), false);
  assert.equal(maskSecret('short'), '[REDACTED:len=5]');

  // Dynamically built synthetic tokens so literal secret patterns never exist in source
  const awsVal = ['AK', 'IA', '0011223344556677'].join('');
  const ghVal = ['gh', 'p_', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z02A'].join('');
  const pemHdr = ['---', '--BEGIN ', 'RSA ', 'PRIVATE ', 'KEY---', '--'].join('');

  const bundle = [
    `const a = "${awsVal}";`,
    `const g = "${ghVal}";`,
    `const c = { api_key: "${randToken}" };`,
    `// ${pemHdr}`,
  ].join('\n');

  const analysis = analyzeBundle(bundle, 'https://app.example.com/main.js');
  assert.equal(analysis.secretCount, 4);
  const serialized = JSON.stringify(analysis);
  assert.equal(serialized.includes(awsVal), false);
  assert.equal(serialized.includes(ghVal), false);
  assert.equal(serialized.includes(randToken), false);
  assert.equal(serialized.includes(pemHdr), false);
});

test('analyzer: passive DOM-XSS sinks record rule, lineNo, and HTML-escaped context', () => {
  const bundle = [
    'const safe = 1;',
    'el.innerHTML = "<img src=x onerror=alert(1)>";',
    'node.outerHTML = userHtml;',
    'document.write(payload);',
    'box.insertAdjacentHTML("beforeend", msg);',
    'eval(code);',
    'const fn = new Function("a", body);',
    'const view = { dangerouslySetInnerHTML: { __html: raw } };',
    'window.location.href = nextPath;',
    'parent.postMessage(data, "*");',
    'window.addEventListener("message", (ev) => { console.log(ev.data); });',
  ].join('\n');

  const analysis = analyzeBundle(bundle, 'https://app.example.com/ui.js');
  const rules = new Set(analysis.findings.map((f) => f.ruleId));
  for (const expected of [
    'xss_inner_html',
    'xss_outer_html',
    'xss_document_write',
    'xss_insert_adjacent_html',
    'xss_eval',
    'xss_new_function',
    'xss_dangerously_set_html',
    'xss_location_sink',
    'xss_postmessage_wildcard',
    'xss_postmessage_no_origin',
  ]) {
    assert.ok(rules.has(expected), `Missing rule ${expected}`);
  }
  const inner = analysis.findings.find((f) => f.ruleId === 'xss_inner_html');
  assert.equal(inner?.lineNo, 2);
  assert.equal(inner?.severity, 'high');
  assert.ok(inner?.maskedPreview.includes('&lt;img'));
  assert.equal(inner?.maskedPreview.includes('<img'), false);
});

test('analyzer: sourcemap extraction and summarizeSourceMap never expose sourcesContent', () => {
  const headerRef = extractSourceMapRef('console.log(1);', '/assets/app.js.map', 'https://app.example.com/assets/app.js');
  assert.equal(headerRef?.resolvedUrl, 'https://app.example.com/assets/app.js.map');

  const inlineRef = extractSourceMapRef('console.log(1);\n//# sourceMappingURL=data:application/json;base64,e30=', null, 'https://app.example.com/app.js');
  assert.equal(inlineRef?.isInlineDataUri, true);

  const secretContent = 'const SUPER_PRIVATE_SOURCE = "do-not-leak";';
  const mapJson = JSON.stringify({
    version: 3,
    sources: ['webpack:///src/index.ts', 'webpack:///src/auth.ts'],
    sourcesContent: [secretContent, 'export const ok = 1;'],
  });
  const summary = summarizeSourceMap(mapJson);
  assert.equal(summary?.version, 3);
  assert.equal(summary?.sourceCount, 2);
  assert.equal(summary?.hasSourcesContent, true);
  assert.equal(JSON.stringify(summary).includes(secretContent), false);
});

test('fetcher: manual redirect blocks SSRF/out-of-scope hops and enforces 256KB bound', async () => {
  const ssrfRedirectFetch: FetchLike = async () =>
    new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/secret.js' } });

  await assert.rejects(
    () => fetchScopedResource('https://app.example.com/a.js', ['app.example.com'], ssrfRedirectFetch),
    /SSRF/i,
  );

  const outOfScopeRedirectFetch: FetchLike = async () =>
    new Response(null, { status: 302, headers: { location: 'https://evil.org/b.js' } });

  await assert.rejects(
    () => fetchScopedResource('https://app.example.com/a.js', ['app.example.com'], outOfScopeRedirectFetch),
    /outside/i,
  );

  const loopFetch: FetchLike = async () =>
    new Response(null, { status: 302, headers: { location: 'https://app.example.com/next.js' } });

  await assert.rejects(
    () => fetchScopedResource('https://app.example.com/a.js', ['app.example.com'], loopFetch),
    /Too many redirects/i,
  );

  const bigBytes = new Uint8Array(MAX_BUNDLE_BYTES + 1024).fill(97); // 'a'
  const bigStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bigBytes.slice(0, 150_000));
      controller.enqueue(bigBytes.slice(150_000));
      controller.close();
    },
  });
  const bigFetch: FetchLike = async () => new Response(bigStream, { status: 200 });
  const bounded = await fetchScopedResource('https://app.example.com/big.js', ['app.example.com'], bigFetch);
  assert.equal(bounded.bytes, MAX_BUNDLE_BYTES);
  assert.equal(bounded.truncated, true);
});

test('fetcher: scanBundleUrl fetches in-scope sourcemap and blocks out-of-scope sourcemap without fetching it', async () => {
  const fetchedUrls: string[] = [];
  const mixedFetch: FetchLike = async (input) => {
    const u = String(input);
    fetchedUrls.push(u);
    if (u.endsWith('/in-scope.js')) {
      return new Response('el.innerHTML = x;\n//# sourceMappingURL=in-scope.js.map', { status: 200 });
    }
    if (u.endsWith('/in-scope.js.map')) {
      return new Response(JSON.stringify({ version: 3, sources: ['src/app.ts'], sourcesContent: ['TOP_SECRET_SRC'] }), { status: 200 });
    }
    if (u.endsWith('/ext-map.js')) {
      return new Response('console.log(1);\n//# sourceMappingURL=https://thirdparty.invalid.org/x.js.map', { status: 200 });
    }
    return new Response('Not found', { status: 404 });
  };

  const res1 = await scanBundleUrl('https://app.example.com/in-scope.js', ['app.example.com'], mixedFetch);
  assert.equal(res1.sourcemapExposed, true);
  assert.ok(res1.findings.some((f) => f.ruleId === 'sourcemap_exposed' && f.severity === 'high'));
  assert.equal(JSON.stringify(res1).includes('TOP_SECRET_SRC'), false);

  fetchedUrls.length = 0;
  const res2 = await scanBundleUrl('https://app.example.com/ext-map.js', ['app.example.com'], mixedFetch);
  assert.equal(res2.sourcemapExposed, false);
  assert.ok(res2.findings.some((f) => f.ruleId === 'sourcemap_blocked'));
  assert.deepEqual(fetchedUrls, ['https://app.example.com/ext-map.js']);
});
