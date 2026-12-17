import { inlineKeyboard, type Btn, type BotContext, type Env } from '@workers-lab/engine';
import { summaryText } from './format';
import { getRun, listFindings, type RunRow } from './store';

/** Buttons under a run: callbacks always, the Mini App only when PUBLIC_URL is a real https URL. */
export function runButtons(env: Env, run: RunRow, t: (k: string) => string): Btn[][] {
  const rows: Btn[][] = [
    [
      { text: t('btn_critical'), data: `ad:c:${run.id}` },
      { text: t('btn_delete'), data: `ad:d:${run.id}` },
    ],
    [{ text: t('btn_retest'), data: `ad:r:${run.id}` }],
  ];
  const base = env.PUBLIC_URL ?? '';
  if (/^https:\/\/[^\s]+$/.test(base) && !base.includes('REPLACE_WITH')) {
    rows.unshift([{ text: t('btn_open'), webApp: `${base.replace(/\/+$/, '')}/tg/app/?run=${encodeURIComponent(run.id)}` }]);
  } else {
    rows.unshift([{ text: t('btn_open'), data: `ad:m:${run.id}` }]);
  }
  return rows;
}

const EN: Record<string, string> = {
  btn_open: '🗺 Heatmap', btn_critical: '🔥 Critical', btn_delete: '🗑 Delete', btn_retest: '🔁 Retest vs previous run',
};

/** One message per ingested batch, to the admin who sent it. */
export async function notifyRun(core: BotContext, adminId: number, runId: string): Promise<void> {
  const run = await getRun(core.env.DB, adminId, runId);
  if (!run) return;
  const findings = await listFindings(core.env.DB, adminId, runId);
  await core.api.sendMessage({
    chat_id: adminId,
    text: summaryText(run, findings),
    parse_mode: 'HTML',
    reply_markup: inlineKeyboard(runButtons(core.env, run, (k) => EN[k] ?? k)),
  });
}
