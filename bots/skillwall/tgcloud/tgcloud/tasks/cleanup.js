import { db, lt } from 'sdk/db';
import { inspections } from '../schema.js';
import { KEEP_DAYS, nowSec } from '../lib/store.js';

export default async function () {
  await db.delete(inspections).where(lt(inspections.createdAt, nowSec() - KEEP_DAYS * 86_400)).run();
}
