import { list } from '../edge';
import type { AppContext } from './context';
import type { CommandHandler, Middleware } from './registry';

/** Global admins: the ids in ADMIN_CHAT_IDS (in a private chat the chat id is the user id). */
export const isGlobalAdmin = (c: AppContext, userId = c.userId) =>
  userId !== null && list(c.env.ADMIN_CHAT_IDS).includes(String(userId));

/** A global admin, or an administrator/creator of the chat. */
export async function isChatAdmin(c: AppContext, chatId = c.chatId, userId = c.userId): Promise<boolean> {
  if (!chatId || !userId) return false;
  if (isGlobalAdmin(c, userId)) return true;
  try {
    const m = await c.api.getChatMember({ chat_id: chatId, user_id: userId });
    return m.status === 'administrator' || m.status === 'creator';
  } catch {
    return false;
  }
}

/** Middleware: replies `admins_only` and stops for anyone who is not an admin here. */
export function adminOnly(): Middleware {
  return async (c, next) => {
    if (!(await isChatAdmin(c))) {
      await c.reply(c.t('admins_only'));
      c.responded = true;
      return;
    }
    await next();
  };
}

/** Middleware: replies `admins_only` and stops for anyone not in ADMIN_CHAT_IDS (even group/channel admins). */
export function ownerOnly(): Middleware {
  return async (c, next) => {
    if (!isGlobalAdmin(c)) {
      await c.reply(c.t('admins_only'));
      c.responded = true;
      return;
    }
    await next();
  };
}

/** Puts one middleware in front of one command: `onCommand('broadcast', guarded(ownerOnly(), run))`. */
export function guarded(mw: Middleware, handler: CommandHandler): CommandHandler {
  return async (c, cmd) => {
    let passed = false;
    c.responded = false;
    await mw(c, async () => { passed = true; });
    c.responded = true;
    if (passed) await handler(c, cmd);
  };
}
