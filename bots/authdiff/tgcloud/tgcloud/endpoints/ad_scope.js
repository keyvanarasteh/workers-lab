import { adminOf } from '../lib/miniapp.js';
import { listScope } from '../lib/store.js';

export default async function (input, ctx) {
  await adminOf(ctx);
  return { scope: await listScope() };
}
