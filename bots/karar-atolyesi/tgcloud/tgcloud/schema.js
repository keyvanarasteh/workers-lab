import { table, integer, text } from 'sdk/db';

// Anonymous decisions. No Telegram ID, free text, exact timestamp or answer text.
export const results = table('results', {
  id: integer('id').primaryKey(),
  day: integer('day').notNull(),
  topic: text('topic').notNull(),
  safe: integer('safe').notNull(),
});

export const settings = table('settings', {
  name: text('name').primaryKey(),
  owner: integer('owner').notNull(),
  target: integer('target').notNull(),
  value: text('value').notNull(),
  updated: integer('updated').notNull(),
});

export const deliveries = table('deliveries', {
  day: integer('day').primaryKey(),
});
