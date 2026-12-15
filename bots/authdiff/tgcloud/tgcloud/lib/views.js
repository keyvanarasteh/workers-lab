// Text views for the Telegram Serverless bot; same content as workers/format.ts. Everything is HTML-escaped,
// long fields are shortened so no message reaches Telegram's 4,096-character limit.
import { escapeHtml } from './engine/format.js';

export const ICON = {
  BOLA_CONFIRMED: '🟥', BFLA: '🟥', VERB_BYPASS: '🟥', BOLA_LIKELY: '🟧', FIELD_LEAK: '🟧',
  ENFORCED: '🟩', PUBLIC: '⬜', BASELINE: '⬜', INCONCLUSIVE: '▫️',
};
const ORDER = ['BOLA_CONFIRMED', 'BFLA', 'VERB_BYPASS', 'FIELD_LEAK', 'BOLA_LIKELY', 'ENFORCED', 'INCONCLUSIVE', 'BASELINE', 'PUBLIC'];
const LAB_STEPS = {
  BOLA_CONFIRMED: 'Log in as {role}, request the object owned by {owner}; the same body comes back.',
  BOLA_LIKELY: "Log in as {role}, request the object owned by {owner}; compare the fields with the owner's answer.",
  BFLA: 'Log in as {role} and call the admin-only endpoint; it answers 2xx.',
  FIELD_LEAK: 'Call the endpoint as {role}; the answer contains sensitive keys.',
  VERB_BYPASS: 'As {role}: GET is refused, but {probe} succeeds on the same URL.',
};

export const cut = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const parse = (s, fallback) => {
  try {
    return JSON.parse(s);
  } catch {
    return fallback;
  }
};
export const countsOf = (run) => parse(run.countsJson, {});
export const cellsOf = (run) => parse(run.cellsJson, []);
const red = (c) => (c.BOLA_CONFIRMED ?? 0) + (c.BFLA ?? 0) + (c.VERB_BYPASS ?? 0);
const amber = (c) => (c.BOLA_LIKELY ?? 0) + (c.FIELD_LEAK ?? 0);

export function runLine(run) {
  const c = countsOf(run);
  const date = new Date(run.createdAt * 1000).toISOString().slice(0, 16).replace('T', ' ');
  return `<code>${escapeHtml(run.id)}</code> · ${date} · ${escapeHtml(cut(run.targetHosts, 60))} · 🟥${red(c)} 🟧${amber(c)} 🟩${c.ENFORCED ?? 0}`;
}

export function matrixText(run) {
  const roles = parse(run.rolesJson, []);
  const rows = new Map();
  for (const cell of cellsOf(run)) {
    const key = `${cell.method} ${cell.path_template}`;
    const row = rows.get(key) ?? new Map();
    const prev = row.get(cell.role);
    if (!prev || ORDER.indexOf(cell.verdict) < ORDER.indexOf(prev)) row.set(cell.role, cell.verdict);
    rows.set(key, row);
  }
  const header = `<b>Run ${escapeHtml(run.id)}</b> · ${escapeHtml(cut(run.label, 60))}\n<code>${roles.map((r) => r.slice(0, 6).padEnd(6)).join(' ')}</code>`;
  const lines = [...rows.entries()].slice(0, 40).map(([key, row]) => {
    const icons = roles.map((r) => (row.get(r) ? ICON[row.get(r)] : '  ')).join('     ');
    return `${icons}  ${escapeHtml(cut(key, 70))}`;
  });
  return `${header}\n${lines.join('\n')}\n\n🟥 bypass · 🟧 leak/likely · 🟩 enforced · ⬜ public/baseline`;
}

export function findingText(f) {
  const ev = parse(f.evidenceJson, {});
  const step = (LAB_STEPS[f.verdict] ?? '')
    .replace('{role}', f.role)
    .replace('{owner}', f.ownerRole ?? 'another user')
    .replace('{probe}', String(ev.probe_method ?? 'another method'));
  const evidence = Object.entries(ev).map(([k, v]) => `${k}=${String(v)}`).join(', ');
  return (
    `${ICON[f.verdict] ?? '•'} <b>#${escapeHtml(f.id)} ${escapeHtml(f.verdict)}</b> (${escapeHtml(f.severity)}, ${escapeHtml(f.owasp)})\n` +
    `<code>${escapeHtml(f.method)} ${escapeHtml(cut(f.pathTemplate, 120))}</code>\n` +
    `role: <b>${escapeHtml(f.role)}</b>${f.ownerRole ? ` · owner: ${escapeHtml(f.ownerRole)}` : ''} · triage: ${escapeHtml(f.triage)}\n` +
    `evidence: <code>${escapeHtml(evidence)}</code>\n` +
    `lab repro: ${escapeHtml(step)}`
  );
}

export function summaryText(run, findings) {
  const c = countsOf(run);
  const top = findings.slice(0, 5).map((f) => `${ICON[f.verdict] ?? '•'} #${escapeHtml(f.id)} ${escapeHtml(f.verdict)} · ${escapeHtml(f.role)} · <code>${escapeHtml(cut(f.pathTemplate, 70))}</code>`);
  return (
    `🔎 <b>AuthDiff run ${escapeHtml(run.id)}</b>\n${escapeHtml(cut(run.targetHosts, 120))} · ${escapeHtml(cut(run.label, 60))}\n` +
    `🟥 ${red(c)} bypass · 🟧 ${amber(c)} leak/likely · 🟩 ${c.ENFORCED ?? 0} enforced\n` +
    (top.length ? `\n${top.join('\n')}` : '\nNo findings.') +
    (findings.length > top.length ? `\n… +${findings.length - top.length} more (/matrix ${escapeHtml(run.id)})` : '')
  );
}

/** The same JSON shape the Workers Mini App endpoints return, so one app.js serves both halves. */
export function findingJson(f) {
  return {
    id: f.id, run_id: f.runId, req: f.req, verdict: f.verdict, severity: f.severity, owasp: f.owasp, method: f.method,
    path_template: f.pathTemplate, role: f.role, owner_role: f.ownerRole, triage: f.triage, created_at: f.createdAt,
    evidence: parse(f.evidenceJson, {}),
  };
}
