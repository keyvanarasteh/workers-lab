import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const dohRules = table('doh_rules', {
  domain: text('domain').primaryKey(),
  action: text('action').notNull(),
  category: text('category').notNull(),
  matchSubdomains: integer('match_subdomains').notNull(),
  createdBy: integer('created_by'),
  createdAt: integer('created_at').notNull(),
});

export const dohSettings = table('doh_settings', {
  key: text('key').primaryKey(),
  value: text('value').notNull(),
  updatedBy: integer('updated_by'),
  updatedAt: integer('updated_at').notNull(),
});

// Privacy invariant: raw client IPs are never stored; profileHash is an opaque digest.
export const dohQueryLogs = table('doh_query_logs', {
  id: integer('id').primaryKey(),
  domain: text('domain').notNull(),
  qtype: text('qtype').notNull(),
  decision: text('decision').notNull(),
  matchedRule: text('matched_rule'),
  category: text('category'),
  profileHash: text('profile_hash').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const dohAuditLogs = table('doh_audit_logs', {
  id: integer('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  detail: text('detail'),
  createdAt: integer('created_at').notNull(),
});

export const dohAlerts = table('doh_alerts', {
  id: integer('id').primaryKey(),
  domain: text('domain').notNull(),
  category: text('category').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
});
