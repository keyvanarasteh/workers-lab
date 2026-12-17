import { syncAllFeeds } from '../lib/config.js';
import { recordAudit } from '../lib/storage.js';

export default async function () {
  const res = await syncAllFeeds();
  await recordAudit({
    actorId: 0,
    action: 'sync:schedule',
    target: 'curated-feeds',
    detail: `${res.feedsSynced} feeds, ${res.domainsUpserted} domains`,
  });
}
