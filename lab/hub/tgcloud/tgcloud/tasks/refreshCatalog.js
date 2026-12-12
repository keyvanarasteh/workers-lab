import { db, fetch } from 'sdk';
import { hubTasks } from '../schema.js';
import { CATALOG_URL, TASKS_URL, mergeCatalog } from '../lib/catalog.js';

async function getJson(url) {
  const res = await fetch(url, { headers: { 'user-agent': 'workers-lab-hub-tgcloud' } });
  if (!res.ok) throw new Error(`${res.status} for ${url}`);
  return res.json();
}

/** A failed download throws before anything is deleted, so the old copy stays. */
export default async function () {
  const rows = mergeCatalog(await getJson(TASKS_URL), await getJson(CATALOG_URL));
  if (!rows.length) return console.warn('empty task list, keeping the old catalog');
  await db.delete(hubTasks).run();
  // One insert is capped by SQLite's variable limit, so write in chunks.
  for (let i = 0; i < rows.length; i += 20) {
    await db.insert(hubTasks).values(rows.slice(i, i + 20)).run();
  }
}
