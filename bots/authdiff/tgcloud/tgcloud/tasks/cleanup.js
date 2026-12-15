import { cleanupOld } from '../lib/store.js';

// Daily (tgcloud.jsonc): runs, findings and audit rows older than 30 days.
export default async function () {
  await cleanupOld();
}
