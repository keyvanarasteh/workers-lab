import { cleanupOld, nowSec } from '../lib/fe.js';

// Daily (tgcloud.jsonc): audit rows, votes and finished requests older than 90 days.
export default async function () {
  await cleanupOld(nowSec());
}
