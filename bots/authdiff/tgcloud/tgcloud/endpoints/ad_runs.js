import { adminOf } from '../lib/miniapp.js';
import { listRuns } from '../lib/store.js';
import { countsOf } from '../lib/views.js';

export default async function (input, ctx) {
  const admin = await adminOf(ctx);
  const runs = await listRuns(admin, 20);
  return { runs: runs.map((r) => ({ id: r.id, label: r.label, hosts: r.targetHosts, created_at: r.createdAt, counts: countsOf(r) })) };
}
