// Text views shared by commands, callbacks and the ingest notification. Everything is HTML-escaped and
// long fields are shortened, so no message reaches Telegram's 4,096-character limit.
import { escapeHtml } from '@workers-lab/engine';
import type { DiffCell, Verdict } from './diff';
import type { FindingRow, RunRow } from './store';

export const ICON: Record<Verdict, string> = {
  BOLA_CONFIRMED: '🟥', BFLA: '🟥', VERB_BYPASS: '🟥',
  BOLA_LIKELY: '🟧', FIELD_LEAK: '🟧',
  ENFORCED: '🟩',
  PUBLIC: '⬜', BASELINE: '⬜', INCONCLUSIVE: '▫️',
};

const LAB_STEPS: Record<string, string> = {
  BOLA_CONFIRMED: 'Log in as {role}, request the object owned by {owner}; the same body comes back.',
  BOLA_LIKELY: 'Log in as {role}, request the object owned by {owner}; compare the fields with the owner\'s answer.',
  BFLA: 'Log in as {role} and call the admin-only endpoint; it answers 2xx.',
  FIELD_LEAK: 'Call the endpoint as {role}; the answer contains sensitive keys.',
  VERB_BYPASS: 'As {role}: GET is refused, but {probe} succeeds on the same URL.',
};

/** Shortens before escaping, so an entity is never cut in half. */
export const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function counts(run: RunRow): Record<string, number> {
  try {
    return JSON.parse(run.counts_json) as Record<string, number>;
  } catch {
    return {};
  }
}

export function cellsOf(run: RunRow): DiffCell[] {
  try {
    return JSON.parse(run.cells_json) as DiffCell[];
  } catch {
    return [];
  }
}

/** Bypass verdicts (red): confirmed BOLA, BFLA and verb bypass. */
export const red = (c: Record<string, number>) => (c.BOLA_CONFIRMED ?? 0) + (c.BFLA ?? 0) + (c.VERB_BYPASS ?? 0);
/** Leak or likely verdicts (amber). */
export const amber = (c: Record<string, number>) => (c.BOLA_LIKELY ?? 0) + (c.FIELD_LEAK ?? 0);

export function runLine(run: RunRow): string {
  const c = counts(run);
  const date = new Date(run.created_at * 1000).toISOString().slice(0, 16).replace('T', ' ');
  return `<code>${escapeHtml(run.id)}</code> · ${date} · ${escapeHtml(cut(run.target_hosts, 60))} · 🟥${red(c)} 🟧${amber(c)} 🟩${c.ENFORCED ?? 0}`;
}

/** A compact Role × Endpoint matrix for Telegram: one line per path template. */
export function matrixText(run: RunRow): string {
  let roles: string[] = [];
  try {
    roles = JSON.parse(run.roles_json) as string[];
  } catch {
    roles = [];
  }
  const rows = new Map<string, Map<string, Verdict>>();
  for (const cell of cellsOf(run)) {
    const key = `${cell.method} ${cell.path_template}`;
    const row = rows.get(key) ?? new Map<string, Verdict>();
    const prev = row.get(cell.role);
    // several objects on one template: keep the worst verdict
    if (!prev || rank(cell.verdict) < rank(prev)) row.set(cell.role, cell.verdict);
    rows.set(key, row);
  }
  const header = `<b>Run ${escapeHtml(run.id)}</b> · ${escapeHtml(cut(run.label, 60))}\n<code>${roles.map((r) => r.slice(0, 6).padEnd(6)).join(' ')}</code>`;
  const lines = [...rows.entries()].slice(0, 40).map(([key, row]) => {
    const icons = roles.map((r) => (row.get(r) ? ICON[row.get(r)!] : '  ')).join('     ');
    return `${icons}  ${escapeHtml(cut(key, 70))}`;
  });
  return `${header}\n${lines.join('\n')}\n\n🟥 bypass · 🟧 leak/likely · 🟩 enforced · ⬜ public/baseline`;
}

const ORDER: Verdict[] = ['BOLA_CONFIRMED', 'BFLA', 'VERB_BYPASS', 'FIELD_LEAK', 'BOLA_LIKELY', 'ENFORCED', 'INCONCLUSIVE', 'BASELINE', 'PUBLIC'];
const rank = (v: Verdict) => ORDER.indexOf(v);

export function findingText(f: FindingRow): string {
  let ev: Record<string, unknown> = {};
  try {
    ev = JSON.parse(f.evidence_json) as Record<string, unknown>;
  } catch {
    ev = {};
  }
  const step = (LAB_STEPS[f.verdict] ?? '')
    .replace('{role}', f.role)
    .replace('{owner}', f.owner_role ?? 'another user')
    .replace('{probe}', String(ev.probe_method ?? 'another method'));
  const evidence = Object.entries(ev).map(([k, v]) => `${k}=${String(v)}`).join(', ');
  return (
    `${ICON[f.verdict as Verdict] ?? '•'} <b>#${f.id} ${escapeHtml(f.verdict)}</b> (${escapeHtml(f.severity)}, ${escapeHtml(f.owasp)})\n` +
    `<code>${escapeHtml(f.method)} ${escapeHtml(cut(f.path_template, 120))}</code>\n` +
    `role: <b>${escapeHtml(f.role)}</b>${f.owner_role ? ` · owner: ${escapeHtml(f.owner_role)}` : ''} · triage: ${escapeHtml(f.triage)}\n` +
    `evidence: <code>${escapeHtml(evidence)}</code>\n` +
    `lab repro: ${escapeHtml(step)}`
  );
}

export function summaryText(run: RunRow, findings: FindingRow[]): string {
  const c = counts(run);
  const top = findings.slice(0, 5).map((f) => `${ICON[f.verdict as Verdict] ?? '•'} #${f.id} ${escapeHtml(f.verdict)} · ${escapeHtml(f.role)} · <code>${escapeHtml(cut(f.path_template, 70))}</code>`);
  return (
    `🔎 <b>AuthDiff run ${escapeHtml(run.id)}</b>\n${escapeHtml(cut(run.target_hosts, 120))} · ${escapeHtml(cut(run.label, 60))}\n` +
    `🟥 ${red(c)} bypass · 🟧 ${amber(c)} leak/likely · 🟩 ${c.ENFORCED ?? 0} enforced\n` +
    (top.length ? `\n${top.join('\n')}` : '\nNo findings.') +
    (findings.length > top.length ? `\n… +${findings.length - top.length} more (/matrix ${escapeHtml(run.id)})` : '')
  );
}
