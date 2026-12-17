import { api } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { digestCounts } from '../lib/store.js';

// Daily (tgcloud.jsonc): at most one message per admin with new findings of the last 24 hours.
export default async function () {
  for (const row of await digestCounts()) {
    if (!(await isAdmin(row.adminId))) continue;
    try {
      await api.sendMessage({ chat_id: row.adminId, text: `📋 <b>AuthDiff</b> — 24h: ${row.high} high, ${row.medium} medium new findings. /runs`, parse_mode: 'HTML' });
    } catch {
      // a blocked chat must not stop the other admins' digests
    }
  }
}
