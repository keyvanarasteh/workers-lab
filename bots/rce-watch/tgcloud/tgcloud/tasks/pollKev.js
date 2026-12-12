import { db, fetch, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { advisories } from '../schema.js';
import { KEV_URL, parseKev } from '../lib/feed.js';

export default async function () {
  const res = await fetch(KEV_URL, { headers: { 'user-agent': 'workers-lab-rce-watch-tgcloud/1.0' } });
  if (!res.ok) return console.warn('KEV feed answered', res.status);
  const items = parseKev(await res.json());

  // The first run only fills the table: nobody wants the whole backlog as alerts.
  const firstRun = (await db.$count(advisories)) === 0;
  const fresh = [];
  for (const item of items) {
    if (await db.select().from(advisories).where(eq(advisories.id, item.id)).get()) continue;
    await db.insert(advisories).values(item).run();
    fresh.push(item.id);
  }
  if (fresh.length && !firstRun) await tasks.enqueue('notify', { ids: fresh });
}
