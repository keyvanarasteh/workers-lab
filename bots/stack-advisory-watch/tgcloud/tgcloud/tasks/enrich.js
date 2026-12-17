import { nowSec, OSV_VULN_URL, parseOsvVuln } from '../lib/advisory.js';
import { feedJson, findingLine } from '../lib/config.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';
import { getEngagement, isKev, stackOf, storeFinding } from '../lib/store.js';

/** Reads each new advisory once, ranks it, stores the finding, alerts the engagement's private chat. */
export default async function ({ engagement, items }) {
  const now = nowSec();
  const eng = await getEngagement(engagement);
  if (!eng || !Array.isArray(items)) return;
  const comps = new Map((await stackOf(eng.slug)).map((c) => [c.id, c]));
  const seen = new Map();
  const stored = [];
  for (const item of items.slice(0, 10)) {
    const comp = comps.get(item.c);
    if (!comp || typeof item.v !== 'string') continue;
    if (!seen.has(item.v)) {
      try {
        seen.set(item.v, parseOsvVuln(await feedJson(OSV_VULN_URL + encodeURIComponent(item.v))));
      } catch (e) {
        console.warn('osv fetch failed', item.v, e?.message);
        seen.set(item.v, null);
      }
    }
    const adv = seen.get(item.v);
    if (!adv) continue;
    const f = await storeFinding(now, eng.slug, comp, adv, await isKev([adv.id, ...adv.aliases]));
    if (f) stored.push({ ...f, asset: comp.asset, ecosystem: comp.ecosystem, pkg: comp.pkg, version: comp.version });
  }
  if (!stored.length || !eng.alertChat) return;
  stored.sort((a, b) => b.score - a.score);
  try {
    await send(eng.alertChat,
      `🛰 <b>${escapeHtml(eng.name)}</b> — ${stored.length} new advisor${stored.length === 1 ? 'y' : 'ies'} for your declared stack\n\n` +
      stored.slice(0, 8).map(findingLine).join('\n\n') + (stored.length > 8 ? `\n\n…and ${stored.length - 8} more: /findings ${eng.slug}` : ''));
  } catch (e) {
    console.warn('alert not sent; findings are stored, see /findings', e?.message);
  }
}
