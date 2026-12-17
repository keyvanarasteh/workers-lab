// GET /m/authdiff/admin — read-only Cloudflare Access Zero Trust overview page.
// Closed (404) until ACCESS_TEAM_DOMAIN and ACCESS_ADMIN_AUD are configured; never falls back to ACCESS_AUD.
import { escapeHtml, HttpError, list, problem, verifyAccess, type Env, type Handler } from '@workers-lab/engine';
import { amber as amberOf, counts, red as redOf } from './format';
import { listAllAudit, listAllRuns, listScope } from './store';

type AdminEnv = Env & { ACCESS_ADMIN_AUD?: string; ACCESS_ADMIN_EMAILS?: string };

const ADMIN_CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

const fmtTime = (sec: number) => new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

export const adminPage: Handler<Env> = async (req, rawEnv) => {
  const env = rawEnv as AdminEnv;
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_ADMIN_AUD) {
    return problem(404, 'Not Found');
  }

  let identity;
  try {
    identity = await verifyAccess(req, { teamDomain: env.ACCESS_TEAM_DOMAIN, aud: env.ACCESS_ADMIN_AUD });
  } catch (e) {
    if (e instanceof HttpError) return problem(e.status, e.message);
    throw e;
  }

  const allowedEmails = list(env.ACCESS_ADMIN_EMAILS ?? '').map((s) => s.toLowerCase());
  if (allowedEmails.length > 0) {
    const email = (identity.email ?? '').toLowerCase();
    if (!email || !allowedEmails.includes(email)) {
      return problem(403, 'Forbidden', 'Email not in ACCESS_ADMIN_EMAILS.');
    }
  }

  const [scope, runs, auditRows] = await Promise.all([
    listScope(env.DB),
    listAllRuns(env.DB, 20),
    listAllAudit(env.DB, 20),
  ]);

  let totalRed = 0;
  let totalAmber = 0;
  let totalGreen = 0;
  const runRowsHtml = runs
    .map((r) => {
      const c = counts(r);
      const red = redOf(c);
      const amber = amberOf(c);
      const green = c.ENFORCED ?? 0;
      totalRed += red;
      totalAmber += amber;
      totalGreen += green;
      return `<tr>
        <td><code>${escapeHtml(r.id)}</code></td>
        <td>${escapeHtml(r.label)}</td>
        <td><code>${escapeHtml(r.target_hosts)}</code></td>
        <td>${escapeHtml(r.source)}</td>
        <td class="num red">${red}</td>
        <td class="num amber">${amber}</td>
        <td class="num green">${green}</td>
        <td>${escapeHtml(fmtTime(r.created_at))}</td>
      </tr>`;
    })
    .join('');

  const scopeHtml = scope.length
    ? scope.map((h) => `<li><code>${escapeHtml(h)}</code></li>`).join('')
    : '<li class="warn">EMPTY — all analysis is refused (fail-closed)</li>';

  const auditRowsHtml = auditRows
    .map(
      (a) => `<tr>
        <td>${escapeHtml(fmtTime(a.created_at))}</td>
        <td>${escapeHtml(String(a.actor_id ?? '-'))}</td>
        <td><code>${escapeHtml(a.action)}</code></td>
        <td><code>${escapeHtml(a.target ?? '-')}</code></td>
        <td><b>${escapeHtml(a.result)}</b></td>
      </tr>`,
    )
    .join('');

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AuthDiff Zero Trust Admin</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f1115;color:#e8e8ea;margin:0;padding:24px;line-height:1.45}
    h1{margin:0 0 4px;font-size:22px} h2{margin:24px 0 8px;font-size:15px}
    .muted{color:#8a8f98;font-size:13px} .warn{color:#f59e0b}
    .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
    .card{background:#191c22;border-radius:10px;padding:12px;border-left:4px solid #4b5563}
    .card.red{border-color:#dc2626} .card.amber{border-color:#d97706} .card.green{border-color:#16a34a}
    .card b{display:block;font-size:22px}
    ul{list-style:none;padding:0;margin:0;display:flex;gap:8px;flex-wrap:wrap}
    li{background:#191c22;padding:6px 10px;border-radius:8px}
    table{width:100%;border-collapse:collapse;background:#191c22;border-radius:10px;overflow:hidden;font-size:13px}
    th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #262b35}
    th{color:#8a8f98;font-weight:600} .num{font-weight:700}
    .red{color:#f87171} .amber{color:#fbbf24} .green{color:#4ade80}
    code{font-family:ui-monospace,Consolas,monospace}
  </style>
</head>
<body>
  <h1>AuthDiff — Zero Trust Admin</h1>
  <p class="muted">Verified Cloudflare Access identity: <b>${escapeHtml(identity.email ?? identity.sub)}</b> · Read-only metadata view</p>
  <div class="cards">
    <div class="card red"><b>${totalRed}</b><span class="muted">BOLA / BFLA / Verb</span></div>
    <div class="card amber"><b>${totalAmber}</b><span class="muted">Likely / Field Leak</span></div>
    <div class="card green"><b>${totalGreen}</b><span class="muted">Enforced</span></div>
  </div>
  <h2>Configured Scope Allow-List</h2>
  <ul>${scopeHtml}</ul>
  <h2>Latest Runs (max 20)</h2>
  <table><thead><tr><th>Run</th><th>Label</th><th>Hosts</th><th>Source</th><th>High</th><th>Med</th><th>OK</th><th>Created</th></tr></thead>
  <tbody>${runRowsHtml || '<tr><td colspan="8" class="muted">No runs recorded.</td></tr>'}</tbody></table>
  <h2>Latest Audit &amp; Refusals (max 20)</h2>
  <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th></tr></thead>
  <tbody>${auditRowsHtml || '<tr><td colspan="5" class="muted">No audit entries.</td></tr>'}</tbody></table>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': ADMIN_CSP,
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    },
  });
};
