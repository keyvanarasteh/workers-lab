import { table, integer, text, real } from 'sdk/db';

export const subscriptions = table('rce_subscriptions', {
  chatId: integer('chat_id').primaryKey(),
  minCvss: real('min_cvss').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const advisories = table('rce_advisories', {
  id: text('id').primaryKey(),
  title: text('title').notNull(),
  cvss: real('cvss').notNull(),
  url: text('url').notNull(),
  added: text('added').notNull(),
});
