// POST /m/authdiff/mcp — stateless Streamable HTTP MCP server for AI coding/pentest agents.
// Read-only and passive: never fetches any target. Authenticates with the admin's derived key
// (Authorization: Bearer <agentkey>) and refuses browser Origin requests.
import { json, list, problem, rateLimit, safeEqual, type Env, type Handler } from '@workers-lab/engine';
import { isHostInScope, parseHttpUrl, readBodyWithLimit } from './batch';
import { compareCells } from './compare';
import { cellsOf } from './format';
import { agentKeyFor } from './ingest';
import { audit, getRun, listFindings, listRuns, listScope } from './store';

type AuthDiffEnv = Env & { AUTHDIFF_AGENT_KEY?: string };

const MCP_MAX_BYTES = 16_384;
const MCP_CALLS_PER_MIN = 60;
const BEARER_RE = /^Bearer\s+([a-f0-9]{64})$/i;
const RUN_ID_RE = /^[a-f0-9]{12}$/;

const TOOLS = [
  {
    name: 'authdiff_check_scope',
    description:
      'Fail-closed scope gate: checks whether a target http(s) URL is inside AuthDiff\'s configured lab allow-list before an agent touches it. Never sends network requests.',
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Target http(s) URL to check against the configured scope allow-list.' },
      },
    },
  },
  {
    name: 'authdiff_list_runs',
    description: 'Lists recent AuthDiff authorization test runs (metadata and verdict counts only, never response bodies).',
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 20, description: 'Maximum runs to return (1..20, default 10).' },
      },
    },
  },
  {
    name: 'authdiff_get_findings',
    description:
      'Returns metadata-only BOLA, BFLA, field-leak, and verb-bypass findings with numeric evidence for one run owned by the authenticated admin.',
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['run_id'],
      properties: {
        run_id: { type: 'string', pattern: '^[a-f0-9]{12}$', description: '12-char hex run id from authdiff_list_runs.' },
        severity: { type: 'string', enum: ['high', 'medium'], description: 'Optional severity filter.' },
      },
    },
  },
  {
    name: 'authdiff_compare_runs',
    description:
      'Retest check: compares two runs of the authenticated admin cell by cell (same method, request and role) and returns which findings were fixed, which are new, which are still open and which were not retested. A cell missing from the newer run is never counted as fixed. Reads stored verdicts only.',
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['run_a', 'run_b'],
      properties: {
        run_a: { type: 'string', pattern: '^[a-f0-9]{12}$', description: 'One run id from authdiff_list_runs.' },
        run_b: { type: 'string', pattern: '^[a-f0-9]{12}$', description: 'The other run id; the older of the two is the baseline.' },
      },
    },
  },
] as const;

function rpcResult(id: unknown, result: unknown) {
  return json({ jsonrpc: '2.0', id: id ?? null, result });
}

function rpcError(id: unknown, code: number, message: string, status = 200) {
  return json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } }, { status });
}

function toolResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload) }],
    structuredContent: payload,
    isError: false,
  };
}

async function authenticateAdmin(req: Request, env: AuthDiffEnv): Promise<number | null> {
  const auth = req.headers.get('authorization') ?? '';
  const m = BEARER_RE.exec(auth.trim());
  if (!m || !env.AUTHDIFF_AGENT_KEY) return null;
  const token = m[1]!.toLowerCase();
  const admins = list(env.ADMIN_CHAT_IDS);
  let matched: number | null = null;
  for (const id of admins) {
    const derived = await agentKeyFor(env.AUTHDIFF_AGENT_KEY, id);
    if (safeEqual(token, derived)) matched = Number(id);
  }
  return matched !== null && Number.isInteger(matched) ? matched : null;
}

async function callTool(
  db: D1Database,
  admin: number,
  name: string,
  args: Record<string, unknown>,
): Promise<{ ok: true; payload: Record<string, unknown> } | { ok: false; message: string }> {
  if (name === 'authdiff_check_scope') {
    if (typeof args.url !== 'string') return { ok: false, message: 'url must be a string.' };
    const parsed = parseHttpUrl(args.url);
    if (!parsed) {
      return { ok: true, payload: { allowed: false, code: 'BAD_URL', reason: 'Provide a valid http(s) URL.' } };
    }
    const scope = await listScope(db);
    if (!scope.length) {
      await audit(db, admin, 'mcp_scope_check', parsed.host, 'SCOPE_EMPTY');
      return {
        ok: true,
        payload: { allowed: false, code: 'SCOPE_EMPTY', host: parsed.host, reason: 'Scope allow-list is empty (fail-closed).' },
      };
    }
    if (!isHostInScope(parsed.host, scope)) {
      await audit(db, admin, 'mcp_scope_check', parsed.host, 'OUT_OF_SCOPE');
      return {
        ok: true,
        payload: { allowed: false, code: 'OUT_OF_SCOPE', host: parsed.host, reason: 'Host is outside the configured scope.' },
      };
    }
    await audit(db, admin, 'mcp_scope_check', parsed.host, 'ok');
    return { ok: true, payload: { allowed: true, code: 'IN_SCOPE', host: parsed.host } };
  }

  if (name === 'authdiff_list_runs') {
    const rawLimit = args.limit ?? 10;
    if (typeof rawLimit !== 'number' || !Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 20) {
      return { ok: false, message: 'limit must be an integer between 1 and 20.' };
    }
    const rows = await listRuns(db, admin, rawLimit);
    return {
      ok: true,
      payload: {
        runs: rows.map((r) => ({
          id: r.id,
          label: r.label,
          hosts: r.target_hosts,
          source: r.source,
          created_at: r.created_at,
          counts: JSON.parse(r.counts_json) as Record<string, number>,
        })),
      },
    };
  }

  if (name === 'authdiff_get_findings') {
    const runId = typeof args.run_id === 'string' ? args.run_id : '';
    if (!RUN_ID_RE.test(runId)) return { ok: false, message: 'run_id must be a 12-char hex string.' };
    const severity = args.severity;
    if (severity !== undefined && severity !== 'high' && severity !== 'medium') {
      return { ok: false, message: 'severity must be "high" or "medium".' };
    }
    const run = await getRun(db, admin, runId);
    if (!run) {
      await audit(db, admin, 'mcp_get_findings', runId, 'NOT_FOUND');
      return { ok: false, message: 'Run not found.' };
    }
    const all = await listFindings(db, admin, runId);
    const filtered = severity ? all.filter((f) => f.severity === severity) : all;
    await audit(db, admin, 'mcp_get_findings', runId, 'ok');
    return {
      ok: true,
      payload: {
        run_id: run.id,
        label: run.label,
        hosts: run.target_hosts,
        findings: filtered.map((f) => ({
          id: f.id,
          req: f.req,
          verdict: f.verdict,
          severity: f.severity,
          owasp: f.owasp,
          method: f.method,
          path_template: f.path_template,
          role: f.role,
          owner_role: f.owner_role,
          triage: f.triage,
          evidence: JSON.parse(f.evidence_json) as unknown,
        })),
      },
    };
  }

  if (name === 'authdiff_compare_runs') {
    const a = typeof args.run_a === 'string' ? args.run_a : '';
    const b = typeof args.run_b === 'string' ? args.run_b : '';
    if (!RUN_ID_RE.test(a) || !RUN_ID_RE.test(b)) return { ok: false, message: 'run_a and run_b must be 12-char hex strings.' };
    if (a === b) return { ok: false, message: 'run_a and run_b must be two different runs.' };
    const [x, y] = await Promise.all([getRun(db, admin, a), getRun(db, admin, b)]);
    if (!x || !y) {
      await audit(db, admin, 'mcp_compare', `${a}>${b}`, 'NOT_FOUND');
      return { ok: false, message: 'Run not found.' };
    }
    const [before, after] = x.created_at <= y.created_at ? [x, y] : [y, x];
    const r = compareCells(cellsOf(before), cellsOf(after));
    await audit(db, admin, 'mcp_compare', `${before.id}>${after.id}`, 'ok');
    return {
      ok: true,
      payload: {
        baseline_run: before.id,
        retest_run: after.id,
        summary: { fixed: r.fixed.length, new: r.added.length, still_open: r.still.length, not_retested: r.untested.length },
        fixed: r.fixed, new: r.added, still_open: r.still, not_retested: r.untested,
      },
    };
  }

  return { ok: false, message: `Unknown tool: ${name}` };
}

export const mcpMethodNotAllowed: Handler<Env> = async () =>
  problem(405, 'Method Not Allowed', 'Use POST for JSON-RPC MCP requests.', { allow: 'POST' });

export const mcp: Handler<Env> = async (req, rawEnv) => {
  const env = rawEnv as AuthDiffEnv;
  if (req.headers.get('origin') !== null) {
    return problem(403, 'Forbidden', 'Browser origins are not allowed on the MCP endpoint.');
  }
  if (!env.AUTHDIFF_AGENT_KEY) {
    return problem(503, 'MCP is closed', 'Set AUTHDIFF_AGENT_KEY to enable MCP.');
  }

  const admin = await authenticateAdmin(req, env);
  if (admin === null) return problem(401, 'UNAUTHORIZED');

  if (!(await rateLimit(env.DB, `ad-mcp:${admin}`, MCP_CALLS_PER_MIN, 60))) {
    return problem(429, 'RATE_LIMITED', 'At most 60 MCP requests per minute.', { 'retry-after': '60' });
  }

  const read = await readBodyWithLimit(req, MCP_MAX_BYTES);
  if (!read.ok) return problem(413, 'TOO_LARGE', read.message);

  let msg: unknown;
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(read.bytes);
    msg = JSON.parse(text);
  } catch {
    return rpcError(null, -32700, 'Parse error', 400);
  }

  if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) {
    return rpcError(null, -32600, 'Invalid Request', 400);
  }

  const reqObj = msg as Record<string, unknown>;
  const id = reqObj.id ?? null;
  if (reqObj.jsonrpc !== '2.0' || typeof reqObj.method !== 'string') {
    return rpcError(id, -32600, 'Invalid Request', 400);
  }

  switch (reqObj.method) {
    case 'initialize':
      return rpcResult(id, {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'authdiff', version: '1.0.0' },
      });
    case 'notifications/initialized':
      return new Response(null, { status: 202 });
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, { tools: TOOLS });
    case 'tools/call': {
      const params = reqObj.params;
      if (typeof params !== 'object' || params === null || Array.isArray(params)) {
        return rpcError(id, -32602, 'Invalid params');
      }
      const p = params as Record<string, unknown>;
      if (typeof p.name !== 'string') return rpcError(id, -32602, 'Tool name is required.');
      const args = p.arguments ?? {};
      if (typeof args !== 'object' || args === null || Array.isArray(args)) {
        return rpcError(id, -32602, 'Tool arguments must be an object.');
      }
      // An unknown tool is a protocol error; a known tool that cannot do its job answers with isError
      // (MCP spec), so the agent sees the reason as a tool result.
      if (!TOOLS.some((t) => t.name === p.name)) return rpcError(id, -32602, `Unknown tool: ${p.name}`);
      const out = await callTool(env.DB, admin, p.name, args as Record<string, unknown>);
      if (!out.ok) return rpcResult(id, { content: [{ type: 'text', text: out.message }], isError: true });
      return rpcResult(id, toolResult(out.payload));
    }
    default:
      return rpcError(id, -32601, `Method not found: ${reqObj.method}`);
  }
};
