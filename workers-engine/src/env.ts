import type { TaskMessage } from './tasks/queue';

/**
 * The bindings and variables every bot built on the engine has. A module that needs more (an API key, a
 * list of domains) reads them with `envOf<MyEnv>(c)`; they are declared in that bot's wrangler.jsonc
 * (`vars`) or set with `wrangler secret put` (secrets).
 */
export interface Env {
  /** D1: users, sessions, rate-limit counters, locks, web sign-in, and each module's own tables */
  DB: D1Database;
  /** KV: webhook de-duplication (update_id) and small caches */
  CACHE: KVNamespace;
  /** Queues: background tasks (tasks/), each run at most once */
  TASKS: Queue<TaskMessage>;
  /** Workers Static Assets: the Mini App's files. Optional: without it /tg/app/ is a 404. */
  ASSETS?: Fetcher;
  /** Workers AI, for modules that use it. Optional. */
  AI?: Ai;

  /** https origin of this worker, e.g. https://my-bot.<you>.workers.dev — the webhook is PUBLIC_URL/tg/webhook */
  PUBLIC_URL: string;
  /** without @ */
  BOT_USERNAME: string;
  /** comma-separated Telegram user ids allowed to use admin commands such as /broadcast */
  ADMIN_CHAT_IDS: string;
  /** title of the Mini App's menu button; `App` when unset */
  MENU_BUTTON_TEXT?: string;
  /** Cloudflare Access team domain (e.g. myteam.cloudflareaccess.com), for PIN sign-in. Empty = PIN sign-in off. */
  ACCESS_TEAM_DOMAIN?: string;
  /** the Access application's AUD tag. Empty = PIN sign-in off. */
  ACCESS_AUD?: string;

  /** secret: from BotFather */
  TELEGRAM_BOT_TOKEN: string;
  /** secret: Telegram echoes it in X-Telegram-Bot-Api-Secret-Token on every webhook call */
  TELEGRAM_WEBHOOK_SECRET: string;
  /** secret: bearer token for /admin/tg/*. Empty = the admin routes are closed to everyone. */
  ADMIN_TOKEN?: string;
}

/** A module's own variables on top of the engine's: `const env = envOf<{ API_KEY?: string }>(c)`. */
export function envOf<E extends object>(c: { env: Env }): Env & Partial<E> {
  return c.env as Env & Partial<E>;
}
