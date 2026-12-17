import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { listAuditLogs, listFindings, listScopes, listSpecs } from '../lib/store.js';

export default async function (_input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only — confidential pentest findings require authorized admin identity.');
  }
  const [scopes, specs, findings, logs] = await Promise.all([
    listScopes(userId),
    listSpecs(userId),
    listFindings(userId, null, 60),
    listAuditLogs(userId, 20),
  ]);
  return { scopes, specs, findings, logs };
}
