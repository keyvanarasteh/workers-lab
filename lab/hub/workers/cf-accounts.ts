import { nowSec, UserError, type Env } from '@workers-lab/engine';
import { collectUsage, worst } from '../../../scripts/lib/cf-usage.mjs';

export interface CfAccountEnv extends Env {
  CF_TOKEN_KEY?: string;
}

const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function importAesKey(secret: string): Promise<CryptoKey> {
  if (!secret) throw new UserError('CF_TOKEN_KEY is not configured.');
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret));
  return crypto.subtle.importKey('raw', hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function encryptToken(secret: string, token: string): Promise<{ encToken: string; iv: string }> {
  const key = await importAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(token));
  return { encToken: b64(new Uint8Array(ct)), iv: b64(iv) };
}

export async function decryptToken(secret: string, encToken: string, iv: string): Promise<string> {
  const key = await importAesKey(secret);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(iv) as BufferSource },
    key,
    unb64(encToken) as BufferSource,
  );
  return new TextDecoder().decode(pt);
}

export async function saveOwnCfAccount(
  db: D1Database,
  secret: string,
  userId: number,
  accountId: string,
  token: string,
  fetcher: typeof fetch = fetch,
): Promise<{ ok: true; accountId: string }> {
  const cleanId = accountId.trim();
  const cleanToken = token.trim();
  if (!/^[0-9a-f]{32}$/i.test(cleanId)) throw new UserError('Invalid Cloudflare account ID (32 hex chars expected).');
  if (cleanToken.length < 16 || cleanToken.length > 512) throw new UserError('Invalid API token.');

  const verify = await fetcher('https://api.cloudflare.com/client/v4/user/tokens/verify', {
    headers: { authorization: `Bearer ${cleanToken}` },
  });
  const body = (await verify.json().catch(() => ({}))) as { success?: boolean };
  if (!verify.ok || !body.success) throw new UserError('Cloudflare token verification failed.');

  const { encToken, iv } = await encryptToken(secret, cleanToken);
  await db
    .prepare(
      'INSERT INTO hub_cf_accounts (user_id, account_id, enc_token, iv, updated_at) VALUES (?, ?, ?, ?, ?) '
      + 'ON CONFLICT(user_id) DO UPDATE SET account_id = excluded.account_id, enc_token = excluded.enc_token, iv = excluded.iv, updated_at = excluded.updated_at',
    )
    .bind(userId, cleanId, encToken, iv, nowSec())
    .run();

  return { ok: true, accountId: cleanId };
}

export async function getOwnCfUsage(
  db: D1Database,
  secret: string,
  userId: number,
  fetcher: typeof fetch = fetch,
  now?: Date,
) {
  const row = await db
    .prepare('SELECT account_id, enc_token, iv FROM hub_cf_accounts WHERE user_id = ?')
    .bind(userId)
    .first<{ account_id: string; enc_token: string; iv: string }>();
  if (!row) return { configured: false as const };

  const token = await decryptToken(secret, row.enc_token, row.iv);
  const report = await collectUsage({ accountId: row.account_id, token, fetch: fetcher, now });
  return {
    configured: true as const,
    accountId: row.account_id,
    level: worst(report),
    report,
  };
}

export async function deleteOwnCfAccount(db: D1Database, userId: number): Promise<{ ok: true }> {
  await db.prepare('DELETE FROM hub_cf_accounts WHERE user_id = ?').bind(userId).run();
  return { ok: true };
}
