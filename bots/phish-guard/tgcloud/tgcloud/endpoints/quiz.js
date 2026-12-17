import { randomIndex } from '../lib/guard.js';
import { QUIZ } from '../lib/phish.js';

// One random awareness question; the answer key stays on the server.
export default async function (input, ctx) {
  if (!ctx.initData?.user?.id) return { error: 'unauthorized' };
  const i = randomIndex(QUIZ.length);
  return { id: i, total: QUIZ.length, text: QUIZ[i].text[input?.lang === 'en' ? 'en' : 'tr'] };
}
