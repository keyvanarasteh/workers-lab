import { defineModule, escapeHtml } from '@workers-lab/engine';

function toHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function makeToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toHex(bytes.buffer);
}

export default defineModule({
  name: 'artifact-vault',
  commands: [
    { command: 'ping', description: { tr: 'Bot çalışıyor mu', en: 'Check bot status' } },
    { command: 'list', description: { tr: 'Dosyaları listele', en: 'List files' } },
    { command: 'verify', description: { tr: 'Hash kontrolü', en: 'Verify hash' } },

  ],
  locales: {
    tr: {
      ping_ok: 'Çalışıyor: <b>{name}</b>',
      no_files: 'Henüz dosya yok.',
      verify_usage: 'Kullanım: <code>/verify &lt;id&gt; &lt;sha256&gt;</code>',
      verify_ok: 'Eşleşti, dosya sağlam (ID: #{id}).',
      verify_fail: 'Eşleşmedi veya dosya bulunamadı.',
      forgot: 'Tüm kayıtların silindi.',
      too_large: 'Dosya çok büyük (en fazla 512 KB).',
      saved:
        '<b>Kaydedildi</b>\n' +
        'ID: <code>{id}</code>\n' +
        'Dosya: <b>{name}</b>\n' +
        'SHA-256: <code>{hash}</code>\n' +
        'Link (1 saat / 1 kullanım): {url}',
    },
    en: {
      ping_ok: 'Alive: <b>{name}</b>',
      no_files: 'No files yet.',
      verify_usage: 'Usage: <code>/verify &lt;id&gt; &lt;sha256&gt;</code>',
      verify_ok: 'Hash matches (ID: #{id}).',
      verify_fail: 'Mismatch or file not found.',
      forgot: 'All your data has been deleted.',
      too_large: 'File too large (max 512 KB).',
      saved:
        '<b>Saved</b>\n' +
        'ID: <code>{id}</code>\n' +
        'File: <b>{name}</b>\n' +
        'SHA-256: <code>{hash}</code>\n' +
        'Link (1 hour / 1 use): {url}',
    },
  },
  register(r) {
    r.onCommand('ping', (c) =>
      c.reply(c.t('ping_ok', { name: escapeHtml(c.from?.first_name ?? 'user') })),
    );

    r.onCommand('list', async (c) => {
      const userId = c.from?.id ?? 0;
      const rows = await c.env.DB.prepare(
        'SELECT id, file_name, size_bytes, sha256 FROM artifacts WHERE user_id = ? ORDER BY id DESC LIMIT 10',
      )
        .bind(userId)
        .all();

      if (!rows.results.length) {
        return c.reply(c.t('no_files'));
      }

      const lines = rows.results.map(
        (row: any) =>
          `#${row.id} ${escapeHtml(row.file_name)} (${row.size_bytes} B) - <code>${row.sha256.slice(0, 12)}...</code>`,
      );
      return c.reply(lines.join('\n'));
    });

    r.onCommand('verify', async (c) => {
      const parts = (c.text ?? '').trim().split(/\s+/);
      const id = Number(parts[1]);
      const hash = (parts[2] ?? '').toLowerCase();
      if (!id || !hash) {
        return c.reply(c.t('verify_usage'));
      }

      const row: any = await c.env.DB.prepare(
        'SELECT sha256 FROM artifacts WHERE id = ? AND user_id = ?',
      )
        .bind(id, c.from?.id ?? 0)
        .first();

      if (row && row.sha256.toLowerCase() === hash) {
        return c.reply(c.t('verify_ok', { id: String(id) }));
      }
      return c.reply(c.t('verify_fail'));
    });

    

    r.use(async (c: any, next: () => Promise<void>) => {
      const doc = c.update?.message?.document ?? c.message?.document;
      if (!doc) return next();
      if ((doc.file_size ?? 0) > 512 * 1024) {
        return c.reply(c.t('too_large'));
      }

      const userId = c.from?.id ?? 0;
      const fileInfo = await c.api.getFile(doc.file_id);
      const fileRes = await fetch(
        `https://api.telegram.org/file/bot${c.env.TELEGRAM_BOT_TOKEN}/${fileInfo.file_path}`,
      );
      const bytes = new Uint8Array(await fileRes.arrayBuffer());

      const digest = await crypto.subtle.digest('SHA-256', bytes);
      const sha256 = toHex(digest);
      const b64 = toBase64(bytes);
      const now = Date.now();
      const fileName = doc.file_name ?? 'file.bin';
      const mimeType = doc.mime_type ?? 'application/octet-stream';

      const insert = await c.env.DB.prepare(
        'INSERT INTO artifacts (user_id, file_name, mime_type, size_bytes, sha256, content_base64, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(userId, fileName, mimeType, bytes.byteLength, sha256, b64, now)
        .run();

      const artifactId = Number(insert.meta.last_row_id);
      const token = makeToken();
      const expiresAt = now + 60 * 60 * 1000;

      await c.env.DB.prepare(
        'INSERT INTO download_tokens (token, artifact_id, user_id, max_downloads, download_count, expires_at, created_at) VALUES (?, ?, ?, 1, 0, ?, ?)',
      )
        .bind(token, artifactId, userId, expiresAt, now)
        .run();

      const baseUrl = (c.env.PUBLIC_URL ?? '').replace(/\/$/, '');
      const url = `${baseUrl}/download/${token}`;

      return c.reply(
        c.t('saved', {
          id: String(artifactId),
          name: escapeHtml(fileName),
          hash: sha256,
          url,
        }),
      );
    });
  },
  privacy: {
    tr: 'Yüklenen dosyalar (max 512 KB), SHA-256 özetleri ve indirme linkleri tutulur. /forget ile silebilirsin.',
    en: 'Uploaded files (max 512 KB), SHA-256 hashes and download links are stored. Use /forget to delete.',
  },
});

export async function handleDownloadRequest(req: Request, env: any): Promise<Response | null> {
  const url = new URL(req.url);
  if (!url.pathname.startsWith('/download/')) return null;

  const token = url.pathname.replace('/download/', '').trim();
    const ua = req.headers.get('user-agent') || '';
  if (req.method === 'HEAD' || /TelegramBot/i.test(ua)) {
    return new Response('Preview disabled', { status: 204 });
  }

  if (!token) return new Response('Missing token', { status: 400 });

  const row: any = await env.DB.prepare(
    `SELECT t.token, t.max_downloads, t.download_count, t.expires_at,
            a.file_name, a.mime_type, a.content_base64
     FROM download_tokens t
     JOIN artifacts a ON a.id = t.artifact_id
     WHERE t.token = ?`,
  )
    .bind(token)
    .first();

  if (!row) return new Response('Invalid token', { status: 404 });
  if (Date.now() > row.expires_at) return new Response('Link expired', { status: 410 });
  if (row.download_count >= row.max_downloads) return new Response('Limit reached', { status: 403 });

  await env.DB.prepare(
    'UPDATE download_tokens SET download_count = download_count + 1 WHERE token = ?',
  )
    .bind(token)
    .run();

  const bytes = fromBase64(row.content_base64);
  return new Response(bytes, {
    status: 200,
    headers: {
      'Content-Type': row.mime_type,
      'Content-Disposition': `attachment; filename="${row.file_name}"`,
    },
  });
}
