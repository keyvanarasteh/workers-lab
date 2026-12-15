import { EndpointError } from 'sdk';
import { adminOf } from '../lib/miniapp.js';
import { audit, setTriage, TRIAGE } from '../lib/store.js';

export default async function (input, ctx) {
  const admin = await adminOf(ctx);
  const id = String(input?.id ?? '');
  const state = String(input?.triage ?? '');
  if (!/^[a-f0-9]{12}$/.test(id) || !TRIAGE.includes(state)) throw new EndpointError('Bad triage');
  if (!(await setTriage(admin, id, state))) throw new EndpointError('Finding not found');
  await audit(admin, 'triage', `#${id}`, state);
  return { ok: true };
}
