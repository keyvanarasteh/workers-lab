import { tasks } from 'sdk';
import { nowSec, OSV_BATCH_URL, parseBatch } from '../lib/advisory.js';
import { feedJson } from '../lib/config.js';
import { audit, getEngagement, knownPairs, scannable } from '../lib/store.js';

const ENRICH_BATCH = 10;

/** Passive: one OSV querybatch for the in-scope stack; new matches go to `enrich` (at most 10 queued tasks). */
export default async function ({ engagement, actor = 0 }) {
  const now = nowSec();
  const eng = await getEngagement(engagement);
  if (!eng) return;
  const comps = await scannable(eng.slug);
  if (!comps.length) return audit(now, actor, eng.slug, 'scan_skipped_empty_scope_or_stack');
  const known = await knownPairs(eng.slug);
  const fresh = [];
  for (let i = 0; i < comps.length; i += 100) {
    const chunk = comps.slice(i, i + 100);
    const raw = await feedJson(OSV_BATCH_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((x) => ({ package: { ecosystem: x.ecosystem, name: x.pkg }, version: x.version })) }),
    });
    parseBatch(raw, chunk.length).forEach((ids, j) => {
      for (const v of ids) if (!known.has(`${eng.slug}|${chunk[j].id}|${v}`)) fresh.push({ c: chunk[j].id, v });
    });
  }
  await audit(now, actor, eng.slug, 'scan', `${comps.length} components, ${fresh.length} new matches`);
  for (let i = 0; i < fresh.length && i < ENRICH_BATCH * 10; i += ENRICH_BATCH) {
    await tasks.enqueue('enrich', { engagement: eng.slug, items: fresh.slice(i, i + ENRICH_BATCH) });
  }
}
