import { db } from 'sdk';
import { lt } from 'sdk/db';
import { users } from '../schema.js';
export default async function () { await db.delete(users).where(lt(users.seenAt, Math.floor(Date.now() / 1000) - 180 * 86_400)).run(); }
