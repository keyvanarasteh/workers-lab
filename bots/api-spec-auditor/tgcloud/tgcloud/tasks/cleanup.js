import { purgeExpiredRecords } from '../lib/store.js';

// Daily 03:15 UTC retention cleanup (30-day rolling purge).
export default async function () {
  await purgeExpiredRecords();
}
