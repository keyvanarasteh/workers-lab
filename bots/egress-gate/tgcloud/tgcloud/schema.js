import { table, integer, text, real } from 'sdk/db';

export const egressRules = table('egress_rules', {
  domain: text('domain').primaryKey(),
  action: text('action').notNull(),
  expiresAt: integer('expires_at'),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const egressQuarantine = table('egress_quarantine', {
  clientId: text('client_id').primaryKey(),
  reason: text('reason').notNull(),
  score: integer('score').notNull(),
  quarantinedAt: integer('quarantined_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
});

export const egressDecisions = table('egress_decisions', {
  id: text('id').primaryKey(),
  userId: integer('user_id').notNull(),
  clientId: text('client_id').notNull(),
  target: text('target').notNull(),
  host: text('host').notNull(),
  verdict: text('verdict').notNull(),
  reason: text('reason').notNull(),
  entropy: real('entropy').notNull(),
  exfilScore: integer('exfil_score').notNull(),
  cost: integer('cost').notNull(),
  dnsIps: text('dns_ips').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const egressAlerts = table('egress_alerts', {
  chatId: integer('chat_id').primaryKey(),
  createdAt: integer('created_at').notNull(),
});
