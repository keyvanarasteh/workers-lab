import { table, integer, text } from 'sdk/db';

/** Chats that receive alarms and the daily digest. */
export const chats = table('fla_chats', {
  chatId: integer('chat_id').primaryKey(),
  createdAt: integer('created_at').notNull(),
});

/** Hourly roll-up per (hour, sensor, source, port, protocol, action); the key is those joined with `|`. Kept 14 days. */
export const stats = table('fla_stats', {
  key: text('key').primaryKey(),
  hour: integer('hour').notNull(),
  sensor: text('sensor').notNull(),
  src: text('src').notNull(),
  dport: integer('dport').notNull(),
  proto: text('proto').notNull(),
  action: text('action').notNull(),
  hits: integer('hits').notNull(),
});

/** Filtered noise and trusted-source lines per hour and sensor, counted only. */
export const noise = table('fla_noise', {
  key: text('key').primaryKey(),
  hour: integer('hour').notNull(),
  sensor: text('sensor').notNull(),
  noise: integer('noise').notNull(),
  trusted: integer('trusted').notNull(),
});

/** Alarms: open -> acked | muted | escalated -> acked. No user ids are stored. Kept 30 days. */
export const incidents = table('fla_incidents', {
  id: integer('id').primaryKey(),
  kind: text('kind').notNull(),
  severity: text('severity').notNull(),
  sensor: text('sensor').notNull(),
  src: text('src').notNull(),
  dport: integer('dport').notNull(),
  hits: integer('hits').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
  closedAt: integer('closed_at'),
});
