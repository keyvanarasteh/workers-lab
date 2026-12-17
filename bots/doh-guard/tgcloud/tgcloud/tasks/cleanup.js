import { cleanupOldLogs } from '../lib/storage.js';

export default async function () {
  await cleanupOldLogs(14);
}
