import { guarded, ownerOnly } from '../../core/admin';
import { defineModule } from '../../engine/module';
import { getProfile } from '../../endpoints/getProfile';
import { broadcast as broadcastTask } from '../../tasks/broadcast';
import { cleanup } from '../../tasks/cleanup';
import { flows } from './callbacks/flows';
import { menu } from './callbacks/menu';
import { settingsCallbacks } from './callbacks/settings';
import { app } from './commands/app';
import { broadcast } from './commands/broadcast';
import { cancel } from './commands/cancel';
import { forget, forgetCallbacks } from './commands/forget';
import { help } from './commands/help';
import { link } from './commands/link';
import { privacy } from './commands/privacy';
import { settings } from './commands/settings';
import { start } from './commands/start';
import { tz } from './commands/tz';
import { unlink } from './commands/unlink';
import { whoami } from './commands/whoami';
import { signup } from './conversations/signup';
import { en, tr } from './locales';
import { inlineQuery, myChatMember } from './updates';

/**
 * The built-in module every bot gets first (createWorker adds it): start menu, help, identity, settings,
 * time zone, a signup conversation (the conversation pattern), browser sign-in, the Mini App, admin
 * broadcast, inline mode, blocked/unblocked tracking, and the privacy pair /privacy + /forget.
 */
export const basics = defineModule({
  name: 'basics',
  commands: [
    { command: 'start', description: { tr: 'Başla', en: 'Start' } },
    { command: 'help', description: { tr: 'Yardım', en: 'Help' } },
    { command: 'whoami', description: { tr: 'Telegram seni nasıl görüyor', en: 'How Telegram sees you' } },
    { command: 'settings', description: { tr: 'Dil ve sıfırlama', en: 'Language and reset' } },
    { command: 'tz', description: { tr: 'Saat dilimi: /tz +3', en: 'Time zone: /tz +3' } },
    { command: 'app', description: { tr: 'Uygulamayı aç', en: 'Open the app' } },
    { command: 'link', description: { tr: 'Tarayıcı girişi için e-posta bağla', en: 'Link an e-mail for browser sign-in' } },
    { command: 'unlink', description: { tr: 'Bağlı e-postaları kaldır', en: 'Remove linked e-mails' } },
    { command: 'privacy', description: { tr: 'Bu bot ne saklıyor', en: 'What this bot stores' } },
    { command: 'forget', description: { tr: 'Tüm verimi sil', en: 'Delete all my data' } },
    { command: 'cancel', description: { tr: 'Süren işlemi bırak', en: 'Stop what is in progress' } },
    { command: 'broadcast', description: { tr: 'Herkese mesaj', en: 'Message everyone' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('start', start)
      .onCommand('help', help)
      .onCommand('whoami', whoami)
      .onCommand('settings', settings)
      .onCommand('tz', tz)
      .onCommand('app', app)
      .onCommand('link', link)
      .onCommand('unlink', unlink)
      .onCommand('privacy', privacy)
      .onCommand('forget', forget)
      .onCommand('cancel', cancel)
      .onCommand('broadcast', guarded(ownerOnly(), broadcast))
      .onCallbackPrefix('menu:', menu)
      .onCallbackPrefix('flow:', flows)
      .onCallbackPrefix('settings:', settingsCallbacks)
      .onCallbackPrefix('forget:', forgetCallbacks)
      .onConversation('signup', signup)
      .onText(/^(hi|hello|merhaba|selam)\b/i, (c) => c.reply(c.t('hi')))
      .setFallback((c) => (c.isPrivate && c.text ? c.reply(c.t('unknown')) : Promise.resolve(null)))
      .onInlineQuery(inlineQuery)
      .onMyChatMember(myChatMember);
  },
  tasks: { broadcast: broadcastTask, cleanup },
  endpoints: { getProfile },
});
