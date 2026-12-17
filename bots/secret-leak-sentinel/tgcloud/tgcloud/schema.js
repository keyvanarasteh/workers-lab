import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const alerts = table('alerts', {
  alertId: text('alert_id').primaryKey(),
  userId: integer('user_id').notNull(),
  repo: text('repo').notNull(),
  ruleId: text('rule_id').notNull(),
  maskedMatch: text('masked_match').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
});
