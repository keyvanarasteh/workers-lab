import { kv } from 'sdk';
import { db } from 'sdk/db';
import { allowlist, inspections, policies } from '../schema.js';
import { ADMIN_KEY, normalizeIds } from './engine/admin.js';
import { send } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { UserError } from './engine/validate.js';
import { describe } from './describe.js';
import { DEFAULT_POLICY, normalizePolicy } from './scanner.js';

export const KEEP_DAYS = 30;
export const ICON = { ALLOW: '✅', WARN: '⚠️', BLOCK: '⛔' };

const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
let seq = 0;

export const nowSec = () => Math.floor(Date.now() / 1000);

/** Short unique ID so `sw:f:<id>` stays well under Telegram's 64-byte callback_data limit. */
export function makeId() {
  seq = (seq + 1) % 46656;
  return `t${Date.now().toString(36)}-${seq.toString(36)}`;
}

/** Pure-JS UTF-8 decoder (Telegram Serverless documents no TextDecoder). */
export function decodeUtf8(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input ?? 0);
  let out = '';
  for (let i = 0; i < bytes.length; ) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < bytes.length) {
      const b1 = bytes[i + 1];
      if ((b1 & 0xc0) !== 0x80) { out += '\ufffd'; i += 1; continue; }
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      out += cp >= 0x80 ? String.fromCharCode(cp) : '\ufffd';
      i += 2;
    } else if ((b0 & 0xf0) === 0xe0 && i + 2 < bytes.length) {
      const b1 = bytes[i + 1], b2 = bytes[i + 2];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) { out += '\ufffd'; i += 1; continue; }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      out += cp >= 0x800 && (cp < 0xd800 || cp > 0xdfff) ? String.fromCharCode(cp) : '\ufffd';
      i += 3;
    } else if ((b0 & 0xf8) === 0xf0 && i + 3 < bytes.length) {
      const b1 = bytes[i + 1], b2 = bytes[i + 2], b3 = bytes[i + 3];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) { out += '\ufffd'; i += 1; continue; }
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      out += cp >= 0x10000 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '\ufffd';
      i += 4;
    } else {
      out += '\ufffd';
      i += 1;
    }
  }
  return out;
}

export function parseHost(raw) {
  const host = String(raw ?? '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!HOST_RE.test(host)) throw new UserError('Geçersiz adres. Örnek: /allowlist add docs.example.com');
  return host;
}

export async function loadPolicy() {
  const row = await db.select().from(policies).get();
  let saved = {};
  if (row?.json) {
    try {
      saved = JSON.parse(row.json);
    } catch {
      saved = {};
    }
  }
  const rows = await db.select().from(allowlist).all();
  const extraHosts = rows.map((r) => r.host).sort();
  return normalizePolicy({ ...saved, egressDomains: [...DEFAULT_POLICY.egressDomains, ...extraHosts] });
}

export async function savePolicy(policy, userId) {
  const { egressDomains: _hosts, ...toggles } = policy;
  const row = { id: 1, json: JSON.stringify(toggles), updatedBy: userId ?? null, updatedAt: nowSec() };
  await db
    .insert(policies)
    .values(row)
    .onConflictDoUpdate({
      target: policies.id,
      set: { json: row.json, updatedBy: row.updatedBy, updatedAt: row.updatedAt },
    })
    .run();
}

export async function recordInspection(r, source, userId) {
  const id = makeId();
  await db
    .insert(inspections)
    .values({
      id,
      userId: userId ?? null,
      source,
      name: r.name,
      kind: r.kind,
      decision: r.decision,
      risk: r.riskScore,
      capabilities: JSON.stringify(r.capabilities),
      findings: JSON.stringify(r.findings.slice(0, 20)),
      size: r.size,
      createdAt: nowSec(),
    })
    .run();
  return id;
}

export async function alertAdmins(r, source, id, exceptUserId = null) {
  const admins = normalizeIds(await kv.get(ADMIN_KEY));
  const codes = r.findingCodes.map((x) => `<code>${escapeHtml(x)}</code>`).join(' ');
  const text = `⛔ <b>SkillWall BLOCK</b> #${escapeHtml(id)} (${escapeHtml(source)})\n<code>${escapeHtml(r.name)}</code> — ${codes}`;
  for (const adminId of admins) {
    if (adminId === exceptUserId) continue;
    try {
      await send(adminId, text);
    } catch (e) {
      console.warn('skillwall admin alert failed', String(e));
    }
  }
}

const WHERE_TEXT = {
  hidden: 'gizli metinde',
  decoded: 'çözülen base64 içinde',
  mcp: 'MCP alanında',
};

export function place(f) {
  return f.line > 0 ? `satır ${f.line}` : (WHERE_TEXT[f.where] ?? 'gizli metinde');
}

export function formatResult(r) {
  const lines = [
    `${ICON[r.decision] ?? '⚠️'} <b>SkillWall — ${escapeHtml(r.decision)}</b> (risk ${r.riskScore}/100)`,
    `Dosya: <code>${escapeHtml(r.name)}</code> (${escapeHtml(r.kind)}, ${(r.size / 1024).toFixed(1)} KB)`,
  ];
  const shown = r.findings.filter((f) => f.code !== 'SECRET_PATH_MENTION');
  if (shown.length) {
    lines.push('', '<b>Bulgular</b>');
    for (const f of shown.slice(0, 5)) {
      lines.push(`• <code>${escapeHtml(f.code)}</code> (${place(f)}): ${escapeHtml(describe(f, 'tr'))}`);
    }
    if (shown.length > 5) lines.push(`… ve ${shown.length - 5} bulgu daha`);
  } else {
    lines.push('', 'Şüpheli bir şey bulunmadı.');
  }
  if (r.hidden) lines.push('', `🕵️ Gizli metin: <code>${escapeHtml(r.hidden)}</code>`);
  if (r.capabilities.length) {
    lines.push('', `İstenen yetkiler: ${r.capabilities.map((x) => `<code>${escapeHtml(x)}</code>`).join(' ')}`);
  }
  return lines.join('\n');
}

export function formatFindings(row) {
  let list = [];
  try {
    list = JSON.parse(row.findings);
  } catch {
    list = [];
  }
  const lines = list.map((f) => `• <code>${escapeHtml(f.code)}</code> (${place(f)}): ${escapeHtml(describe(f, 'tr'))}`);
  return `#${escapeHtml(row.id)} <code>${escapeHtml(row.name)}</code> — ${escapeHtml(row.decision)}\n${lines.join('\n') || 'Şüpheli bir şey bulunmadı.'}`;
}
