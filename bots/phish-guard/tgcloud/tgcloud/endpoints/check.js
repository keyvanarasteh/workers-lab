import { limit, checkLink } from '../lib/guard.js';
import { reasonText } from '../lib/phish.js';

// Mini App link check. The platform verified the init data: ctx.initData.user is the caller.
export default async function (input, ctx) {
  const userId = ctx.initData?.user?.id;
  if (!userId) return { error: 'unauthorized' };
  const lang = input?.lang === 'en' ? 'en' : 'tr';
  try {
    await limit('check', userId);
    const { a } = await checkLink(userId, String(input?.url ?? ''));
    return { verdict: a.verdict, score: a.score, host: a.host, domain: a.domain, reasons: a.reasons.map((r) => reasonText(r, lang, a.brand)) };
  } catch (e) {
    return { error: e.message };
  }
}
