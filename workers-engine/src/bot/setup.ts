import { json, type Handler } from '../edge';
import type { Env } from '../env';
import { allowedUpdates } from '../handlers';
import { currentBot } from '../lib/context';
import { appUrl } from '../modules/basics/links';
import { BotApi } from './api';

const webhookUrl = (env: Env) => `${env.PUBLIC_URL.replace(/\/$/, '')}/tg/webhook`;

/** The public command menu for one locale, from every module's `commands` (admin commands left out). */
export function menuFor(locale: string, fallback: string) {
  return currentBot().commands
    .filter((c) => !c.admin)
    .map((c) => ({ command: c.command, description: (c.description[locale] ?? c.description[fallback] ?? c.command).slice(0, 256) }));
}

/**
 * POST /admin/tg/setup (ADMIN_TOKEN). Points Telegram at the webhook with the secret token and only the
 * update types this bot handles, sets the command menu in every locale the bot has, and the Mini App
 * menu button when PUBLIC_URL is https. Run it after every deploy that changes commands: `npm run setup`.
 */
export const setupWebhook: Handler<Env> = async (_req, env) => {
  const bot = currentBot();
  const api = new BotApi(env.TELEGRAM_BOT_TOKEN);
  const allowed = allowedUpdates(bot);
  await api.setWebhook({ url: webhookUrl(env), secret_token: env.TELEGRAM_WEBHOOK_SECRET, allowed_updates: allowed, max_connections: 40 });
  const fallback = bot.locales.fallback;
  for (const locale of bot.locales.list()) {
    if (locale !== fallback) await api.setMyCommands({ commands: menuFor(locale, fallback), language_code: locale });
  }
  await api.setMyCommands({ commands: menuFor(fallback, fallback) });
  const app = env.ASSETS ? appUrl(env) : null;
  await api.setChatMenuButton({ menu_button: app ? { type: 'web_app', text: env.MENU_BUTTON_TEXT || 'App', web_app: { url: app } } : { type: 'commands' } });
  const me = await api.getMe();
  return json({ ok: true, bot: me.username, allowed_updates: allowed, commands: bot.commands.length, mini_app: app });
};

/**
 * GET /admin/tg/webhook (ADMIN_TOKEN) — what Telegram has (pending updates, last error) and `inSync`: whether
 * its URL and allowed_updates match this bot, like BotFather's "Webhook matches your handlers".
 */
export const webhookInfo: Handler<Env> = async (_req, env) => {
  const info = await new BotApi(env.TELEGRAM_BOT_TOKEN).getWebhookInfo();
  const ours = allowedUpdates(currentBot());
  const theirs = (Array.isArray(info.allowed_updates) ? (info.allowed_updates as string[]) : []).slice().sort();
  return json({ inSync: info.url === webhookUrl(env) && ours.join() === theirs.join(), allowed_updates: ours, telegram: info });
};
