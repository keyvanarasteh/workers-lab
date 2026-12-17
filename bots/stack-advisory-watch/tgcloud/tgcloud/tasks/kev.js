import { db } from 'sdk';
import { gt } from 'sdk/db';
import { KEV_URL, parseKevIds } from '../lib/advisory.js';
import { feedJson } from '../lib/config.js';
import { kevIds } from '../schema.js';

// Daily (tgcloud.jsonc): CISA's Known Exploited Vulnerabilities ids, to flag findings exploited in the wild.
export default async function () {
  const items = parseKevIds(await feedJson(KEV_URL));
  if (!items.length) return console.warn('kev feed empty, list kept');
  const unique = [...new Map(items.map((k) => [k.cve, k])).values()];
  // the list is replaced; batch inserts are capped by SQLite's variable limit: 100 rows × 2 columns each
  await db.delete(kevIds).where(gt(kevIds.cve, '')).run();
  for (let i = 0; i < unique.length; i += 100) await db.insert(kevIds).values(unique.slice(i, i + 100)).run();
  console.log('kev refreshed', items.length);
}
