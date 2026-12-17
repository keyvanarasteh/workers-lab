import { db, fetch, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { advisories } from '../schema.js';
import { KEV_URL, parseKevFirewall } from '../lib/triage.js';

/** A run may queue 10 tasks and NVD answers 5 requests per 30 s: 5 advisories per triage task, 35 s apart. */
const PER_TASK = 5;
const SPACING_SEC = 35;

/** Schedule, every 12 hours: store new firewall entries of CISA KEV and queue their triage. */
export default async function () {
  const res = await fetch(KEV_URL, { headers: { 'user-agent': 'workers-lab-fw-patch-triage-tgcloud/1.0' } });
  if (!res.ok) return console.warn('KEV feed answered', res.status);
  const items = parseKevFirewall(await res.json());

  // The first run only fills the table: nobody wants the whole backlog as alerts.
  const firstRun = (await db.$count(advisories)) === 0;
  const fresh = [];
  for (const item of items) {
    if (await db.select().from(advisories).where(eq(advisories.cveId, item.cveId)).get()) continue;
    await db.insert(advisories).values({ ...item, cvss: null }).run();
    fresh.push(item.cveId);
  }
  for (let i = 0; i < fresh.length; i += PER_TASK) {
    const ids = fresh.slice(i, i + PER_TASK);
    await tasks.enqueue('triage', { ids, alert: !firstRun }, i ? { delay: (i / PER_TASK) * SPACING_SEC } : undefined);
  }
}
