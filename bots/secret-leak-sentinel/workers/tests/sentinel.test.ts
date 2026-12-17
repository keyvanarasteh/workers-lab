import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics, createBot, createWorker, handleMessage, nowSec,
  type Env, type TaskContext,
} from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import sentinel, { scanPushTask, type RelayPayload, type SentinelEnv } from '../module';
import {
  computeHmacHex, maskSecret, parseUnifiedDiff, scanPatchText, signRelayEnvelope,
  verifyGithubSignature, verifyRelayEnvelope,
} from '../scanner';

// Construct synthetic test tokens dynamically so repo secret scanners never flag test fixtures.
const FAKE_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');
const FAKE_GH_PAT = ['ghp_', 'A'.repeat(36)].join('');
const FAKE_PEM_HEADER = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
const FAKE_TG_TOKEN = ['123456789:', 'B'.repeat(35)].join('');

function memoryKv() {
  const store = new Map<string, string>();
  return {
    store,
    kv: {
      async get(key: string) {
        return store.get(key) ?? null;
      },
      async put(key: string, value: string) {
        store.set(key, value);
      },
    } as unknown as KVNamespace,
  };
}

test('secret-leak-sentinel: verifyGithubSignature validates HMAC-SHA256 in constant time', async () => {
  const secret = 'webhook-test-secret';
  const body = JSON.stringify({ zen: 'Keep it logically awesome.' });
  const validSig = `sha256=${await computeHmacHex(secret, body)}`;

  assert.equal(await verifyGithubSignature(secret, body, validSig), true);
  assert.equal(await verifyGithubSignature(secret, `${body} `, validSig), false);
  assert.equal(await verifyGithubSignature('wrong-secret', body, validSig), false);
  assert.equal(await verifyGithubSignature(secret, body, null), false);
  assert.equal(await verifyGithubSignature(secret, body, 'sha1=deadbeef'), false);
});

test('secret-leak-sentinel: scanPatchText detects secrets only on added lines and masks them', () => {
  const patch = [
    '+++ b/src/config.ts',
    `-const removedAws = "${FAKE_AWS_KEY}";`,
    ` const contextPat = "${FAKE_GH_PAT}";`,
    `+const awsKey = "${FAKE_AWS_KEY}";`,
    `+const ghPat = "${FAKE_GH_PAT}";`,
    `+const pem = "${FAKE_PEM_HEADER}";`,
    `+const tgToken = "${FAKE_TG_TOKEN}";`,
    '+API_KEY=super_secret_demo_value_12345',
  ].join('\n');

  const findings = scanPatchText('src/config.ts', patch);
  const ruleIds = findings.map((f) => f.ruleId);

  assert.deepEqual(ruleIds, [
    'aws-access-key',
    'github-pat',
    'private-key',
    'telegram-bot-token',
    'generic-secret',
  ]);

  for (const finding of findings) {
    assert.equal(finding.filePath, 'src/config.ts');
    assert.ok(!finding.maskedMatch.includes(FAKE_AWS_KEY));
    assert.ok(!finding.maskedMatch.includes(FAKE_GH_PAT));
    assert.ok(!finding.maskedMatch.includes(FAKE_TG_TOKEN));
    assert.ok(!finding.maskedMatch.includes('super_secret_demo_value_12345'));
  }

  assert.equal(maskSecret('short'), '****');
  assert.equal(maskSecret(FAKE_AWS_KEY), 'AKIA...CDEF');
});

test('secret-leak-sentinel: verifyRelayEnvelope enforces HMAC signature and timestamp window', async () => {
  const secret = 'relay-test-secret';
  const nowMs = 1_760_000_000_000;
  const ts = String(Math.floor(nowMs / 1000));
  const nonce = 'nonce-abc-123';
  const body = JSON.stringify({ alertId: 'a1' });
  const sig = await signRelayEnvelope(secret, ts, nonce, body);

  assert.deepEqual(await verifyRelayEnvelope(secret, ts, nonce, sig, body, nowMs), { ok: true });

  const expired = await verifyRelayEnvelope(secret, String(Number(ts) - 600), nonce, sig, body, nowMs);
  assert.equal(expired.ok, false);
  assert.equal(expired.reason, 'timestamp_expired');

  const tampered = await verifyRelayEnvelope(secret, ts, nonce, sig, '{"alertId":"a2"}', nowMs);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, 'invalid_signature');

  const missing = await verifyRelayEnvelope(secret, null, nonce, sig, body, nowMs);
  assert.equal(missing.ok, false);
  assert.equal(missing.reason, 'missing_headers');
});

test('secret-leak-sentinel: GitHub webhook route enforces HMAC (401), replay (409), public-only (403), and queues push (202)', async () => {
  const worker = createWorker([sentinel]);
  const { kv } = memoryKv();
  const queued: unknown[] = [];
  const { core } = fakeCore();

  const env = {
    ...core.env,
    CACHE: kv,
    TASKS: { send: async (msg: unknown) => { queued.push(msg); } } as unknown as Queue,
    GITHUB_WEBHOOK_SECRET: 'gh-secret-1',
  } as unknown as Env & SentinelEnv;

  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;

  const publicPayload = JSON.stringify({
    ref: 'refs/heads/main',
    repository: { full_name: 'demo/public-repo', private: false },
    commits: [{ id: 'abcdef1234567', files: [] }],
  });

  // 1. Invalid signature -> 401
  const badRes = await worker.fetch!(
    new Request('https://sentinel.example/m/secret-leak-sentinel/webhooks/github', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-hub-signature-256': 'sha256=0000',
        'x-github-delivery': 'deliv-1',
        'x-github-event': 'push',
      },
      body: publicPayload,
    }),
    env,
    ctx,
  );
  assert.equal(badRes.status, 401);

  // 2. Valid signature -> 202 queued
  const validSig = `sha256=${await computeHmacHex('gh-secret-1', publicPayload)}`;
  const okRes = await worker.fetch!(
    new Request('https://sentinel.example/m/secret-leak-sentinel/webhooks/github', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-hub-signature-256': validSig,
        'x-github-delivery': 'deliv-1',
        'x-github-event': 'push',
      },
      body: publicPayload,
    }),
    env,
    ctx,
  );
  assert.equal(okRes.status, 202);
  assert.equal(queued.length, 1);

  // 3. Replayed delivery ID -> 409
  const replayRes = await worker.fetch!(
    new Request('https://sentinel.example/m/secret-leak-sentinel/webhooks/github', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-hub-signature-256': validSig,
        'x-github-delivery': 'deliv-1',
        'x-github-event': 'push',
      },
      body: publicPayload,
    }),
    env,
    ctx,
  );
  assert.equal(replayRes.status, 409);

  // 4. Private repository -> 403
  const privatePayload = JSON.stringify({
    ref: 'refs/heads/main',
    repository: { full_name: 'demo/private-repo', private: true },
    commits: [],
  });
  const privSig = `sha256=${await computeHmacHex('gh-secret-1', privatePayload)}`;
  const privRes = await worker.fetch!(
    new Request('https://sentinel.example/m/secret-leak-sentinel/webhooks/github', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-hub-signature-256': privSig,
        'x-github-delivery': 'deliv-2',
        'x-github-event': 'push',
      },
      body: privatePayload,
    }),
    env,
    ctx,
  );
  assert.equal(privRes.status, 403);
});

test('secret-leak-sentinel: relay route validates signature, blocks replay (409), and sends Telegram alert with inline buttons', async () => {
  const worker = createWorker([sentinel]);
  const { kv } = memoryKv();
  const { core } = fakeCore();
  const telegramRequests: Array<{ url: string; body: Record<string, unknown> }> = [];

  const env = {
    ...core.env,
    CACHE: kv,
    TELEGRAM_BOT_TOKEN: 'test-bot-token',
    ADMIN_CHAT_IDS: '999',
    RELAY_SIGNING_SECRET: 'relay-secret-1',
  } as unknown as Env & SentinelEnv;

  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const payload: RelayPayload = {
    alertId: 'alrt12345678',
    repo: 'demo/public-repo',
    branch: 'main',
    commitSha: '1234567890abcdef',
    commitUrl: 'https://github.com/demo/public-repo/commit/1234567890abcdef',
    author: 'alice',
    ruleId: 'aws-access-key',
    label: 'AWS Access Key ID',
    severity: 'critical',
    filePath: '.env.example',
    maskedMatch: 'AKIA...CDEF',
  };
  const rawBody = JSON.stringify(payload);
  const ts = String(nowSec());
  const nonce = 'relay-nonce-1';
  const sig = await signRelayEnvelope('relay-secret-1', ts, nonce, rawBody);

  // Invalid signature -> 401
  const badRes = await worker.fetch!(
    new Request('https://relay.internal/m/secret-leak-sentinel/relay', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-relay-timestamp': ts,
        'x-relay-nonce': nonce,
        'x-relay-signature': 'bad-sig',
      },
      body: rawBody,
    }),
    env,
    ctx,
  );
  assert.equal(badRes.status, 401);

  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    telegramRequests.push({
      url: String(input),
      body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
    });
    return Response.json({ ok: true, result: {} });
  }) as typeof fetch;

  try {
    // Valid relay -> 200
    const okRes = await worker.fetch!(
      new Request('https://relay.internal/m/secret-leak-sentinel/relay', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-relay-timestamp': ts,
          'x-relay-nonce': nonce,
          'x-relay-signature': sig,
        },
        body: rawBody,
      }),
      env,
      ctx,
    );
    assert.equal(okRes.status, 200);
    assert.equal(telegramRequests.length, 1);
    assert.equal(telegramRequests[0]?.body.chat_id, 999);
    const markup = telegramRequests[0]?.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    const callbacks = markup.inline_keyboard.flat().map((b) => b.callback_data);
    assert.deepEqual(callbacks, [
      'sentinel:ack:alrt12345678',
      'sentinel:fp:alrt12345678',
      'sentinel:revoke:alrt12345678',
    ]);

    // Replayed nonce -> 409
    const replayRes = await worker.fetch!(
      new Request('https://relay.internal/m/secret-leak-sentinel/relay', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-relay-timestamp': ts,
          'x-relay-nonce': nonce,
          'x-relay-signature': sig,
        },
        body: rawBody,
      }),
      env,
      ctx,
    );
    assert.equal(replayRes.status, 409);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('secret-leak-sentinel: scanPushTask stores masked alert in D1 and calls signed RELAY service binding', async () => {
  const { core, db } = fakeCore();
  const relayCalls: Array<{ url: string; headers: Headers; body: string }> = [];
  const relayBinding = {
    async fetch(url: string, init?: RequestInit) {
      relayCalls.push({
        url,
        headers: new Headers(init?.headers),
        body: String(init?.body ?? ''),
      });
      return Response.json({ ok: true });
    },
  } as unknown as Fetcher;

  const taskCtx = {
    ...core,
    env: {
      ...core.env,
      RELAY_SIGNING_SECRET: 'relay-secret-2',
      RELAY: relayBinding,
    },
    enqueue: async () => {},
  } as unknown as TaskContext;

  await scanPushTask(
    {
      deliveryId: 'deliv-scan-1',
      repo: 'demo/public-repo',
      branch: 'main',
      commits: [
        {
          id: 'deadbeef123456',
          author: { username: 'dev' },
          files: [{ filename: 'app.ts', patch: `+const key = "${FAKE_AWS_KEY}";` }],
        },
      ],
    },
    taskCtx,
  );

  const insert = db.statements.find((s) => /INSERT INTO sentinel_alerts/.test(s.sql));
  assert.ok(insert, 'expected alert insert into sentinel_alerts');
  assert.ok(!insert.binds.some((b) => String(b).includes(FAKE_AWS_KEY)), 'raw secret must never be stored in D1');
  assert.ok(insert.binds.includes('AKIA...CDEF'));

  assert.equal(relayCalls.length, 1);
  assert.equal(relayCalls[0]?.url, 'https://relay.internal/m/secret-leak-sentinel/relay');
  const check = await verifyRelayEnvelope(
    'relay-secret-2',
    relayCalls[0]!.headers.get('x-relay-timestamp'),
    relayCalls[0]!.headers.get('x-relay-nonce'),
    relayCalls[0]!.headers.get('x-relay-signature'),
    relayCalls[0]!.body,
  );
  assert.equal(check.ok, true);
});

test('secret-leak-sentinel: scanPushTask falls back to github.com .patch when api.github.com returns 403', async () => {
  const { core, db } = fakeCore();
  const rawPatch = [
    'From deadbeef Mon Sep 17 00:00:00 2001',
    'diff --git a/.env b/.env',
    'new file mode 100644',
    '--- /dev/null',
    '+++ b/.env',
    '@@ -0,0 +1 @@',
    `+AWS_KEY=${FAKE_AWS_KEY}`,
  ].join('\n');

  assert.equal(parseUnifiedDiff(rawPatch)[0]?.filename, '.env');

  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith('https://api.github.com/')) {
      return new Response('rate limit exceeded', { status: 403 });
    }
    return new Response(rawPatch, { status: 200 });
  }) as typeof fetch;

  try {
    await scanPushTask(
      {
        deliveryId: 'deliv-fallback-1',
        repo: 'demo/public-repo',
        branch: 'main',
        commits: [{ id: 'deadbeef123456' }],
      },
      {
        ...core,
        env: { ...core.env },
        enqueue: async () => {},
      } as unknown as TaskContext,
    );
  } finally {
    globalThis.fetch = realFetch;
  }

  const insert = db.statements.find((s) => /INSERT INTO sentinel_alerts/.test(s.sql));
  assert.ok(insert, 'expected alert insert via .patch fallback');
  assert.ok(insert.binds.includes('.env'));
  assert.ok(insert.binds.includes('AKIA...CDEF'));
});

test('secret-leak-sentinel: commands enforce admin guard and forget removes subscriber', async () => {
  const bot = createBot([basics, sentinel]);
  const { core, api, db } = fakeCore();
  const botCore = { ...core, bot };

  await handleMessage(bot.registry, fakeMessage('/status'), botCore);
  await handleMessage(bot.registry, fakeMessage('/subscribe'), botCore);

  const texts = api.sent().map((p) => String(p.text));
  assert.match(texts[0] ?? '', /WRK-11 Secret-Leak Sentinel/);
  assert.match(texts[1] ?? '', /admins/i);
  assert.equal(db.statements.some((s) => /INSERT INTO sentinel_subscribers/.test(s.sql)), false);

  await sentinel.forget?.(db as unknown as D1Database, 42);
  assert.ok(db.statements.some((s) => /DELETE FROM sentinel_subscribers/.test(s.sql) && s.binds[0] === 42));
});
