import { db, tasks } from 'sdk';
import { engagements } from '../schema.js';

// Every 12 hours (tgcloud.jsonc). A run may queue at most 10 tasks.
export default async function () {
  for (const e of await db.select().from(engagements).limit(10).all()) await tasks.enqueue('scan', { engagement: e.slug });
}
