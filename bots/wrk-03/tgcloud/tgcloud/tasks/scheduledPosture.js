import { db } from 'sdk';
import { domains } from '../schema.js';

export default async function scheduledPosture() {
  const rows = await db.select().from(domains).all();
  return { checked: rows.length };
}
