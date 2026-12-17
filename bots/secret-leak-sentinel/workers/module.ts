import {
  adminOnly, defineEndpoint, defineModule, envOf, escapeHtml, guarded, json, log, nowSec, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  parseUnifiedDiff, scanPatchText, signRelayEnvelope, verifyGithubSignature, verifyRelayEnvelope,
  type SecretFinding,
} from './scanner';

export interface SentinelEnv {
  GITHUB_WEBHOOK_SECRET?: string;
  GITHUB_TOKEN?: string;
  RELAY_SIGNING_SECRET?: string;
  RELAY?: Fetcher;
}

export interface PushCommitInput {
  id: string;
  url?: string;
  author?: { name?: string; username?: string };
  files?: Array<{ filename: string; patch?: string }>;
}

export interface ScanPushJob {
  deliveryId: string;
  repo: string;
  branch: string;
  commits: PushCommitInput[];
}

export interface RelayPayload {
  alertId: string;
  repo: string;
  branch: string;
  commitSha: string;
  commitUrl: string;
  author: string;
  ruleId: string;
  label: string;
  severity: string;
  filePath: string;
  maskedMatch: string;
}

interface AlertRow {
  id: string;
  repo: string;
  branch: string;
  commit_sha: string;
  commit_url: string;
  author: string;
  rule_id: string;
  severity: string;
  file_path: string;
  masked_match: string;
  status: string;
  created_at: number;
}

const DELIVERY_PREFIX = 'sentinel:delivery:';
const NONCE_PREFIX = 'sentinel:nonce:';
const DELIVERY_TTL_SEC = 86_400;
const NONCE_TTL_SEC = 600;
const MAX_BODY_BYTES = 512 * 1024;

/** Catch refused KV writes (1,000 writes/day free-tier cap) so a single write failure never crashes the isolate. */
async function tryPut(cache: KVNamespace, key: string, value: string, expirationTtl: number): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl });
    return true;
  } catch (err) {
    log('warn', 'secret-leak-sentinel cache write failed', { key, error: String(err) });
    return false;
  }
}

async function fetchCommitFiles(
  repo: string,
  sha: string,
  githubToken?: string,
): Promise<Array<{ filename: string; patch?: string }>> {
  const [owner = '', name = ''] = repo.split('/');
  if (!owner || !name) return [];

  const apiUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commits/${encodeURIComponent(sha)}`;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'workers-lab-secret-leak-sentinel',
  };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;

  try {
    const res = await fetch(apiUrl, { headers });
    if (res.ok) {
      const data = (await res.json()) as { files?: Array<{ filename: string; patch?: string }> };
      if (Array.isArray(data.files) && data.files.length > 0) return data.files;
    } else {
      log('warn', 'github api commit fetch failed; falling back to .patch', { repo, sha, status: res.status });
    }
  } catch (err) {
    log('warn', 'github api commit fetch threw; falling back to .patch', { repo, sha, error: String(err) });
  }

  // Fallback for public repos when api.github.com rate-limits shared Cloudflare egress IPs.
  const patchUrl = `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commit/${encodeURIComponent(sha)}.patch`;
  const patchRes = await fetch(patchUrl, {
    headers: { 'User-Agent': 'workers-lab-secret-leak-sentinel' },
  });
  if (!patchRes.ok) {
    log('warn', 'github .patch commit fetch failed', { repo, sha, status: patchRes.status });
    return [];
  }
  const rawPatch = await patchRes.text();
  return parseUnifiedDiff(rawPatch);
}

async function sendTelegramAlert(
  token: string,
  chatId: number,
  payload: RelayPayload,
): Promise<void> {
  if (!token) {
    log('warn', 'telegram bot token missing for relay send', { chatId, alertId: payload.alertId });
    return;
  }
  const text =
    `<b>[${escapeHtml(payload.severity.toUpperCase())}] Secret Leak Detected</b>\n` +
    `Repo: <code>${escapeHtml(payload.repo)}</code> (${escapeHtml(payload.branch)})\n` +
    `Rule: <b>${escapeHtml(payload.label)}</b> (<code>${escapeHtml(payload.ruleId)}</code>)\n` +
    `File: <code>${escapeHtml(payload.filePath)}</code>\n` +
    `Match: <code>${escapeHtml(payload.maskedMatch)}</code>\n` +
    `Author: ${escapeHtml(payload.author)}\n` +
    `<a href="${escapeHtml(payload.commitUrl)}">Inspect Commit (${escapeHtml(payload.commitSha.slice(0, 7))})</a>`;

  const reply_markup = {
    inline_keyboard: [
      [
        { text: 'Acknowledge', callback_data: `sentinel:ack:${payload.alertId}` },
        { text: 'False Positive', callback_data: `sentinel:fp:${payload.alertId}` },
      ],
      [{ text: 'Revoke Checklist', callback_data: `sentinel:revoke:${payload.alertId}` }],
    ],
  };

  const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: 'HTML',
      link_preview_options: { is_disabled: true },
      reply_markup,
    }),
  });
  if (!res.ok) {
    log('warn', 'relay telegram send failed', { chatId, status: res.status });
  }
}

export async function dispatchSignedRelay(env: Env & Partial<SentinelEnv>, payload: RelayPayload): Promise<boolean> {
  const secret = env.RELAY_SIGNING_SECRET ?? '';
  if (!secret || !env.RELAY) {
    log('warn', 'relay binding or signing secret missing', { alertId: payload.alertId });
    return false;
  }
  const body = JSON.stringify(payload);
  const timestamp = String(nowSec());
  const nonce = crypto.randomUUID();
  const signature = await signRelayEnvelope(secret, timestamp, nonce, body);

  const res = await env.RELAY.fetch('https://relay.internal/m/secret-leak-sentinel/relay', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-relay-timestamp': timestamp,
      'x-relay-nonce': nonce,
      'x-relay-signature': signature,
    },
    body,
  });
  return res.ok;
}

export async function scanPushTask(input: unknown, c: TaskContext): Promise<void> {
  const job = (input ?? {}) as ScanPushJob;
  if (!job.repo || !Array.isArray(job.commits)) return;

  const senv = envOf<SentinelEnv>(c);
  log('info', 'scan_push started', { deliveryId: job.deliveryId, repo: job.repo, commits: job.commits.length });

  for (const commit of job.commits.slice(0, 5)) {
    if (!commit?.id) continue;
    const files = Array.isArray(commit.files) && commit.files.length > 0
      ? commit.files
      : await fetchCommitFiles(job.repo, commit.id, senv.GITHUB_TOKEN);

    const findings: SecretFinding[] = [];
    for (const file of files) {
      if (!file.patch) continue;
      findings.push(...scanPatchText(file.filename, file.patch));
    }

    log('info', 'scan_push commit scanned', {
      repo: job.repo,
      sha: commit.id.slice(0, 7),
      files: files.length,
      findings: findings.length,
    });

    const author = commit.author?.username ?? commit.author?.name ?? 'unknown';
    const commitUrl = commit.url ?? `https://github.com/${job.repo}/commit/${commit.id}`;

    for (const finding of findings) {
      const alertId = crypto.randomUUID().slice(0, 12);
      const ts = nowSec();
      await c.env.DB.prepare(
        'INSERT INTO sentinel_alerts (id, delivery_id, repo, branch, commit_sha, commit_url, author, rule_id, severity, file_path, masked_match, status, created_at, updated_at) ' +
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(
          alertId,
          job.deliveryId,
          job.repo,
          job.branch,
          commit.id,
          commitUrl,
          author,
          finding.ruleId,
          finding.severity,
          finding.filePath,
          finding.maskedMatch,
          'open',
          ts,
          ts,
        )
        .run();

      await dispatchSignedRelay(senv, {
        alertId,
        repo: job.repo,
        branch: job.branch,
        commitSha: commit.id,
        commitUrl,
        author,
        ruleId: finding.ruleId,
        label: finding.label,
        severity: finding.severity,
        filePath: finding.filePath,
        maskedMatch: finding.maskedMatch,
      });
    }
  }
}

const getAlerts = defineEndpoint('alerts', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const { results } = await c.env.DB.prepare(
    'SELECT id, repo, branch, commit_sha, commit_url, author, rule_id, severity, file_path, masked_match, status, created_at ' +
    'FROM sentinel_alerts ORDER BY created_at DESC LIMIT 20',
  ).all<AlertRow>();
  return { alerts: results };
});

export default defineModule({
  name: 'secret-leak-sentinel',
  commands: [
    { command: 'status', description: { tr: 'Sentinel durumunu goster', en: 'Show sentinel status' } },
    { command: 'alerts', description: { tr: 'Son secret sizinti uyarilarini listele', en: 'List recent secret leak alerts' } },
    { command: 'subscribe', description: { tr: 'Bu sohbeti uyarilara ekle', en: 'Subscribe this chat to alerts' }, admin: true },
    { command: 'unsubscribe', description: { tr: 'Bu sohbeti uyarilardan cikar', en: 'Unsubscribe this chat from alerts' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('status', async (c) => {
      const counts = await c.env.DB.prepare(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count FROM sentinel_alerts",
      ).first<{ total: number; open_count: number | null }>();
      const subs = await c.env.DB.prepare('SELECT COUNT(*) AS cnt FROM sentinel_subscribers').first<{ cnt: number }>();
      return c.reply(
        c.t('sentinel_status', {
          total: String(counts?.total ?? 0),
          open: String(counts?.open_count ?? 0),
          subs: String(subs?.cnt ?? 0),
        }),
      );
    });

    r.onCommand('alerts', async (c) => {
      const { results } = await c.env.DB.prepare(
        'SELECT id, repo, rule_id, severity, file_path, masked_match, status FROM sentinel_alerts ORDER BY created_at DESC LIMIT 5',
      ).all<AlertRow>();
      if (!results.length) return c.reply(c.t('alerts_empty'));

      const lines = results.map(
        (a) =>
          `• <b>[${escapeHtml(a.severity.toUpperCase())}]</b> <code>${escapeHtml(a.repo)}</code> — ${escapeHtml(a.rule_id)} (<code>${escapeHtml(a.status)}</code>)`,
      );
      const kb = results.map((a) => [
        { text: `Ack ${a.id.slice(0, 6)}`, data: `sentinel:ack:${a.id}` },
        { text: 'False Positive', data: `sentinel:fp:${a.id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('alerts_title')}\n\n${lines.join('\n')}`, kb);
    });

    r.onCommand(
      'subscribe',
      guarded(adminOnly(), async (c) => {
        if (c.chatId == null) throw new UserError('Chat required.');
        await c.env.DB.prepare(
          'INSERT INTO sentinel_subscribers (chat_id, created_at) VALUES (?, ?) ON CONFLICT(chat_id) DO NOTHING',
        )
          .bind(c.chatId, nowSec())
          .run();
        return c.reply(c.t('sub_ok'));
      }),
    );

    r.onCommand(
      'unsubscribe',
      guarded(adminOnly(), async (c) => {
        if (c.chatId == null) throw new UserError('Chat required.');
        await c.env.DB.prepare('DELETE FROM sentinel_subscribers WHERE chat_id = ?').bind(c.chatId).run();
        return c.reply(c.t('unsub_ok'));
      }),
    );

    r.onCallbackPrefix('sentinel:ack:', async (c, { rest }) => {
      const res = await c.env.DB.prepare('UPDATE sentinel_alerts SET status = ?, updated_at = ? WHERE id = ?')
        .bind('acknowledged', nowSec(), rest)
        .run();
      if (!res.meta.changes) return c.answer(c.t('alert_not_found'), { show_alert: true });
      await c.answer(c.t('ack_ok'));
      return c.reply(`${c.t('ack_ok')} (<code>${escapeHtml(rest)}</code>)`);
    });

    r.onCallbackPrefix('sentinel:fp:', async (c, { rest }) => {
      const res = await c.env.DB.prepare('UPDATE sentinel_alerts SET status = ?, updated_at = ? WHERE id = ?')
        .bind('false_positive', nowSec(), rest)
        .run();
      if (!res.meta.changes) return c.answer(c.t('alert_not_found'), { show_alert: true });
      await c.answer(c.t('fp_ok'));
      return c.reply(`${c.t('fp_ok')} (<code>${escapeHtml(rest)}</code>)`);
    });

    r.onCallbackPrefix('sentinel:revoke:', async (c) => {
      await c.answer();
      return c.reply(c.t('revoke_steps'));
    });
  },
  routes: [
    {
      method: 'POST',
      path: '/webhooks/github',
      handler: async (req, env) => {
        const senv = envOf<SentinelEnv>({ env });
        const rawBody = await req.text();
        if (rawBody.length > MAX_BODY_BYTES) {
          return json({ error: 'payload_too_large' }, { status: 413 });
        }

        const sig = req.headers.get('x-hub-signature-256');
        const ok = await verifyGithubSignature(senv.GITHUB_WEBHOOK_SECRET ?? '', rawBody, sig);
        if (!ok) return json({ error: 'invalid_signature' }, { status: 401 });

        const deliveryId = req.headers.get('x-github-delivery');
        if (!deliveryId) return json({ error: 'missing_delivery_id' }, { status: 400 });

        const deliveryKey = `${DELIVERY_PREFIX}${deliveryId}`;
        if (await env.CACHE.get(deliveryKey)) {
          return json({ error: 'replay_detected', deliveryId }, { status: 409 });
        }
        await tryPut(env.CACHE, deliveryKey, '1', DELIVERY_TTL_SEC);

        const event = req.headers.get('x-github-event') ?? 'push';
        if (event === 'ping') return json({ ok: true, event: 'ping' }, { status: 200 });
        if (event !== 'push') return json({ ok: true, ignored: event }, { status: 202 });

        let payload: {
          ref?: string;
          after?: string;
          repository?: { full_name?: string; private?: boolean };
          commits?: PushCommitInput[];
          head_commit?: PushCommitInput | null;
        };
        try {
          payload = JSON.parse(rawBody);
        } catch {
          return json({ error: 'invalid_json' }, { status: 400 });
        }

        if (payload.repository?.private === true) {
          return json({ error: 'private_repo_out_of_scope' }, { status: 403 });
        }
        const repo = payload.repository?.full_name;
        if (!repo) return json({ error: 'missing_repository' }, { status: 400 });

        const branch = (payload.ref ?? 'refs/heads/main').replace(/^refs\/heads\//, '');
        let commits: PushCommitInput[] = Array.isArray(payload.commits) ? payload.commits : [];
        if (commits.length === 0 && payload.head_commit?.id) {
          commits = [payload.head_commit];
        } else if (commits.length === 0 && payload.after && !/^0+$/.test(payload.after)) {
          commits = [{ id: payload.after }];
        }

        const job: ScanPushJob = {
          deliveryId,
          repo,
          branch,
          commits,
        };

        await env.TASKS.send({
          name: 'scan_push',
          input: job,
          enqueuedAt: nowSec(),
        });

        log('info', 'github push queued', { deliveryId, repo, branch, commits: job.commits.length });
        return json({ ok: true, queued: true, deliveryId, commits: job.commits.length }, { status: 202 });
      },
    },
    {
      method: 'POST',
      path: '/relay',
      handler: async (req, env) => {
        const senv = envOf<SentinelEnv>({ env });
        const rawBody = await req.text();
        if (rawBody.length > MAX_BODY_BYTES) {
          return json({ error: 'payload_too_large' }, { status: 413 });
        }

        const ts = req.headers.get('x-relay-timestamp');
        const nonce = req.headers.get('x-relay-nonce');
        const sig = req.headers.get('x-relay-signature');

        const check = await verifyRelayEnvelope(senv.RELAY_SIGNING_SECRET ?? '', ts, nonce, sig, rawBody);
        if (!check.ok) return json({ error: check.reason ?? 'unauthorized' }, { status: 401 });

        const nonceKey = `${NONCE_PREFIX}${nonce}`;
        if (await env.CACHE.get(nonceKey)) {
          return json({ error: 'relay_replay_detected' }, { status: 409 });
        }
        await tryPut(env.CACHE, nonceKey, '1', NONCE_TTL_SEC);

        let payload: RelayPayload;
        try {
          payload = JSON.parse(rawBody) as RelayPayload;
        } catch {
          return json({ error: 'invalid_json' }, { status: 400 });
        }

        const now = nowSec();
        await env.DB.prepare('UPDATE sentinel_alerts SET relayed_at = ?, updated_at = ? WHERE id = ?')
          .bind(now, now, payload.alertId)
          .run();

        const { results } = await env.DB.prepare('SELECT chat_id FROM sentinel_subscribers').all<{ chat_id: number }>();
        const chatIds = new Set<number>(results.map((row) => row.chat_id));
        if (chatIds.size === 0 && env.ADMIN_CHAT_IDS) {
          for (const part of env.ADMIN_CHAT_IDS.split(',')) {
            const parsed = Number(part.trim());
            if (Number.isFinite(parsed) && parsed !== 0) chatIds.add(parsed);
          }
        }

        for (const chatId of chatIds) {
          await sendTelegramAlert(env.TELEGRAM_BOT_TOKEN, chatId, payload);
        }

        return json({ ok: true, relayed: true, recipients: chatIds.size }, { status: 200 });
      },
    },
  ],
  tasks: {
    scan_push: scanPushTask,
  },
  endpoints: {
    alerts: getAlerts,
  },
  privacy: {
    tr: 'secret-leak-sentinel yalnizca abone olan sohbet kimliklerini ve maskelenmis sizinti uyari kayitlarini saklar.',
    en: 'secret-leak-sentinel stores only subscribed chat IDs and masked secret leak alert metadata.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM sentinel_subscribers WHERE chat_id = ?').bind(userId).run();
  },
  async cleanup(c: BotContext) {
    const cutoff = nowSec() - 30 * 86_400;
    const res = await c.env.DB.prepare('DELETE FROM sentinel_alerts WHERE created_at < ?').bind(cutoff).run();
    return { deletedAlerts: res.meta.changes ?? 0 };
  },
});
