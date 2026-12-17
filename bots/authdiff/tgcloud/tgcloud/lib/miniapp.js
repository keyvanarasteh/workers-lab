import { EndpointError } from 'sdk';
import { isAdmin } from './engine/admin.js';

/** The platform has verified the init data; the caller must also be one of the stored admin ids. */
export async function adminOf(ctx) {
  const id = ctx?.initData?.user?.id;
  if (!Number.isSafeInteger(id) || !(await isAdmin(id))) throw new EndpointError('Admins only');
  return id;
}

export function runIdOf(input) {
  const id = String(input?.run ?? '');
  if (!/^[a-f0-9]{12}$/.test(id)) throw new EndpointError('Bad run id');
  return id;
}
