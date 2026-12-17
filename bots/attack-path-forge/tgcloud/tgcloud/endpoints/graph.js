import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { listEdges, listScope } from '../lib/config.js';
import { buildAttackChains } from '../lib/graph.js';

export default async function graph(_input, ctx) {
  const userId = ctx?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  const scope = await listScope();
  const edges = await listEdges(100);
  const chains = buildAttackChains(edges, '', 10);
  const tactics = {};
  for (const e of edges) {
    if (e.status !== 'false_positive') {
      tactics[e.tactic] = (tactics[e.tactic] ?? 0) + 1;
    }
  }
  return { scope, edges, chains, tactics };
}
