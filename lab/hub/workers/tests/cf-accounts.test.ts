import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  decryptToken,
  deleteOwnCfAccount,
  encryptToken,
  getOwnCfUsage,
  saveOwnCfAccount,
} from '../cf-accounts';
import { hubModule } from '../module';

function memCfDb() {
  const rows = new Map<number, { user_id: number; account_id: string; enc_token: string; iv: string; updated_at: number }>();
  const db = {
    rows,
    prepare(sql: string) {
      let binds: unknown[] = [];
      const stmt = {
        bind(...b: unknown[]) { binds = b; return stmt; },
        async run() {
          if (sql.startsWith('INSERT INTO hub_cf_accounts')) {
            const [user_id, account_id, enc_token, iv, updated_at] = binds as [number, string, string, string, number];
            rows.set(user_id, { user_id, account_id, enc_token, iv, updated_at });
          } else if (sql.startsWith('DELETE FROM hub_cf_accounts')) {
            rows.delete(binds[0] as number);
          }
          return { meta: { changes: 1 } };
        },
        async first<T>() {
          if (sql.includes('FROM hub_cf_accounts')) {
            return (rows.get(binds[0] as number) ?? null) as T | null;
          }
          return null as T | null;
        },
        async all<T>() { return { results: [] as T[] }; },
      };
      return stmt;
    },
  };
  return db as unknown as D1Database & { rows: typeof rows };
}

test('own cf accounts: AES-GCM encrypt/decrypt roundtrip and fail-closed without key', async () => {
  const { encToken, iv } = await encryptToken('super-secret-key', 'cf-read-only-token-123456');
  assert.notEqual(encToken, 'cf-read-only-token-123456');
  assert.equal(await decryptToken('super-secret-key', encToken, iv), 'cf-read-only-token-123456');
  await assert.rejects(() => encryptToken('', 'cf-read-only-token-123456'), /CF_TOKEN_KEY/);
});

test('own cf accounts: save encrypted token, read usage, delete, and /forget wipe', async () => {
  const db = memCfDb();
  const secret = 'worker-cf-token-key-secret';
  const accountId = '0123456789abcdef0123456789abcdef';
  const token = 'cf_ro_token_value_1234567890';

  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/user/tokens/verify')) {
      return Response.json({ success: true });
    }
    if (url.endsWith('/graphql')) {
      return Response.json({
        data: {
          viewer: {
            accounts: [
              {
                rows: [
                  {
                    sum: { requests: 1200, errors: 0, rowsRead: 50, rowsWritten: 10, billableOperations: 0, totalNeurons: 0, duration: 0 },
                    quantiles: { cpuTimeP99: 1500 },
                    dimensions: { scriptName: 'my-bot', status: 'ok', actionType: 'read', databaseId: 'd1', namespaceId: 'kv1' },
                    max: { databaseSizeBytes: 100, byteCount: 50 },
                  },
                ],
              },
            ],
          },
        },
      });
    }
    return Response.json({ success: true, result: [], result_info: { total_pages: 1 } });
  };

  const saved = await saveOwnCfAccount(db, secret, 42, accountId, token, mockFetch);
  assert.deepEqual(saved, { ok: true, accountId });

  const stored = db.rows.get(42);
  assert.ok(stored);
  assert.notEqual(stored.enc_token, token);
  assert.equal(stored.enc_token.includes(token), false);

  const usage = await getOwnCfUsage(db, secret, 42, mockFetch, new Date('2026-12-12T12:00:00Z'));
  assert.equal(usage.configured, true);
  if (usage.configured) {
    assert.equal(usage.accountId, accountId);
    assert.equal(usage.level, 'ok');
  }

  await deleteOwnCfAccount(db, 42);
  assert.equal(db.rows.has(42), false);
  assert.deepEqual(await getOwnCfUsage(db, secret, 42, mockFetch), { configured: false });

  // Re-save and verify hubModule.forget wipes it too.
  await saveOwnCfAccount(db, secret, 42, accountId, token, mockFetch);
  assert.equal(db.rows.has(42), true);
  await hubModule.forget!(db, 42);
  assert.equal(db.rows.has(42), false);
});
