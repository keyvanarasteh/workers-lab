import { db, kv } from 'sdk';
import { eq } from 'sdk/db';
import { runs } from '../schema.js';
import { formatRun, triageButtons } from '../lib/config.js';
import { send } from '../lib/engine/bot.js';

export default async function notifyRun({ runId } = {}) {
  if (!runId) return;
  const run = await db.select().from(runs).where(eq(runs.runId, runId)).get();
  if (!run) return;
  const admins = (await kv.get('admin:ids')) ?? [];
  const text = formatRun(run);
  const reply_markup = triageButtons(run.runId);
  for (const chatId of admins) {
    await send(chatId, text, { reply_markup });
  }
}
