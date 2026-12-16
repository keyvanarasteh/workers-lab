import { cleanupOld } from '../lib/store.js';

// Scheduled nightly: roll-ups and noise counters after 14 days, incidents after 30.
export default async function () {
  await cleanupOld();
}
