import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const firewallChecks = table('firewall_checks', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  engine: text('engine').notNull(),
  riskScore: integer('risk_score').notNull(),
  severity: text('severity').notNull(),
  summary: text('summary').notNull(),
  createdAt: integer('created_at').notNull(),
});
