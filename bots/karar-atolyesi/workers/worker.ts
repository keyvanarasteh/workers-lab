import { createWorker, safeEqual, problem, type Update } from '@workers-lab/engine';
import module from './module';

const engine = createWorker([module], {fallbackLocale:'tr'});
const handle = engine.fetch!;
const visible = new Set(['start','help','scenarios','ping','app','privacy','forget']);
for (const cmd of engine.bot.commands) if (!visible.has(cmd.command)) cmd.admin = true;

// Remove personal display fields before the common tracking middleware sees a webhook.
// The engine still checks the secret, size and update id on the forwarded request.
export function minimize(update:Update) {
  const user = update.message?.from ?? update.callback_query?.from;
  if (user) {
    user.first_name = '';
    delete user.last_name;
    delete user.username;
    delete user.language_code;
  }
  return update;
}

engine.fetch = async (req, env, ctx) => {
  const path = new URL(req.url).pathname;
  if (path.startsWith('/tg/auth/') || (path.startsWith('/tg/api/') && path !== '/tg/api/workshop')) {
    return problem(404,'Not found');
  }
  if (path === '/tg/webhook' && req.method === 'POST') {
    const secret = req.headers.get('x-telegram-bot-api-secret-token') ?? '';
    if (!env.TELEGRAM_WEBHOOK_SECRET || !safeEqual(secret,env.TELEGRAM_WEBHOOK_SECRET)) return problem(401,'Unauthorized');
    if (Number(req.headers.get('content-length')) > 1_000_000) return problem(413,'Too large');
    const body = await req.text();
    if (body.length > 1_000_000) return problem(413,'Too large');
    try {
      const update = JSON.parse(body) as Update;
      if (!update || !Number.isSafeInteger(update.update_id)) return problem(400,'Invalid update');
      if (!update.message && !update.callback_query) return new Response('OK');
      req = new Request(req.url,{method:'POST',headers:req.headers,body:JSON.stringify(minimize(update))});
    } catch { return problem(400,'Invalid update'); }
  }
  return handle(req,env,ctx);
};
export default engine;
