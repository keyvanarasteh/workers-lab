import { db, fetch } from 'sdk';
import { lt } from 'sdk/db';
import { feed } from '../schema.js';
import { bodyText, now } from '../lib/guard.js';

const FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';
const MAX_HOSTS = 3000;
const KEEP_SEC = 7 * 86_400;

/** Host names out of a feed body (one URL per line), deduplicated and capped. */
export function feedHosts(body) {
  const out = new Set();
  for (const line of String(body).split('\n')) {
    if (out.size >= MAX_HOSTS) break;
    try {
      const u = new URL(line.trim());
      if (u.protocol === 'http:' || u.protocol === 'https:') out.add(u.hostname.toLowerCase());
    } catch {
      // not a URL
    }
  }
  return [...out];
}

// Daily schedule (and /feed_refresh): refreshes the snapshot of the public OpenPhish feed. Fixed URL only.
export default async function () {
  const res = await fetch(FEED_URL);
  if (!res.ok) return;
  const t = now();
  for (const host of feedHosts((await bodyText(res)).slice(0, 2_000_000))) {
    await db.insert(feed).values({ host, seenAt: t }).onConflictDoUpdate({ target: feed.host, set: { seenAt: t } }).run();
  }
  await db.delete(feed).where(lt(feed.seenAt, t - KEEP_SEC)).run();
}
