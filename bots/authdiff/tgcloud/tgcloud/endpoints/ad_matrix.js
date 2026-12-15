import { EndpointError } from 'sdk';
import { adminOf, runIdOf } from '../lib/miniapp.js';
import { getRun, listFindings } from '../lib/store.js';
import { cellsOf, countsOf, findingJson } from '../lib/views.js';

export default async function (input, ctx) {
  const admin = await adminOf(ctx);
  const run = await getRun(admin, runIdOf(input));
  if (!run) throw new EndpointError('Run not found');
  return {
    run: { id: run.id, label: run.label, hosts: run.targetHosts, created_at: run.createdAt, roles: JSON.parse(run.rolesJson), counts: countsOf(run) },
    cells: cellsOf(run),
    findings: (await listFindings(admin, run.id)).map(findingJson),
  };
}
