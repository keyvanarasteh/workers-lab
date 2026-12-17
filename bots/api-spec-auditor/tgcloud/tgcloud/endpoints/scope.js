import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { normalizeScopePattern } from '../lib/auditor.js';
import { deleteScope, upsertScope } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  try {
    const action = String(input?.action ?? 'add');
    const pattern = normalizeScopePattern(input?.pattern ?? '');
    const note = String(input?.note ?? '').trim().slice(0, 120);
    if (action === 'del') {
      await deleteScope(userId, pattern);
      return { removed: pattern };
    }
    await upsertScope(userId, pattern, note);
    return { added: pattern };
  } catch (e) {
    throw new EndpointError(e?.message || 'Invalid scope input.');
  }
}
