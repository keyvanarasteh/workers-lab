import { adminOf } from '../lib/miniapp.js';
import { listAudit } from '../lib/store.js';

export default async function (input, ctx) {
  const admin = await adminOf(ctx);
  const rows = await listAudit(admin, 20, true);
  return { rows: rows.map((r) => ({ action: r.action, target: r.target, result: r.result, created_at: r.createdAt })) };
}
