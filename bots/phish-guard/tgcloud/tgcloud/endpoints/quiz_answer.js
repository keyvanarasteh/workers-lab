import { answerQuiz, limit } from '../lib/guard.js';

export default async function (input, ctx) {
  const userId = ctx.initData?.user?.id;
  if (!userId) return { error: 'unauthorized' };
  try {
    await limit('quiz', userId);
    const r = await answerQuiz(userId, Number(input?.id), input?.phish === true);
    return { right: r.right, why: r.scenario.why[input?.lang === 'en' ? 'en' : 'tr'], correct: r.correct, total: r.total };
  } catch (e) {
    return { error: e.message };
  }
}
