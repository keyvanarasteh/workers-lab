import { table, integer, text } from 'sdk/db';

export const osDomains = table('os_domains', {
  domain: text('domain').primaryKey(),
  addedBy: integer('added_by').notNull(),
  lastScore: integer('last_score'),
  lastGrade: text('last_grade'),
  mutedUntil: integer('muted_until').notNull().default(0),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const osAudits = table('os_audits', {
  id: text('id').primaryKey(),
  domain: text('domain').notNull(),
  actorId: integer('actor_id').notNull(),
  score: integer('score').notNull(),
  grade: text('grade').notNull(),
  cloaked: integer('cloaked').notNull(),
  findingsJson: text('findings_json').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const osCidrSnapshots = table('os_cidr_snapshots', {
  id: text('id').primaryKey(),
  fingerprint: text('fingerprint').notNull(),
  ipv4Count: integer('ipv4_count').notNull(),
  ipv6Count: integer('ipv6_count').notNull(),
  cidrsJson: text('cidrs_json').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const osAuditLog = table('os_audit_log', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  decision: text('decision').notNull(),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
