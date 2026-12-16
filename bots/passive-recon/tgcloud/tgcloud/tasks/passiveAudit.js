import { db } from 'sdk';
import { scopes } from '../schema.js';

export default async function passiveAudit() {
  const rows = await db.select().from(scopes).all();
  if (!rows.length) return { checked: 0 };
  return { checked: rows.length };
}
