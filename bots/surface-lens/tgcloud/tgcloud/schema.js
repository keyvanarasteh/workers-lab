import { table, integer, text } from 'sdk/db';

export const slScope = table('sl_scope', {
  entry: text('entry').primaryKey(),
  kind: text('kind').notNull(),
  addedBy: integer('added_by').notNull(),
  lastScore: integer('last_score'),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const slSnapshots = table('sl_snapshots', {
  id: text('id').primaryKey(),
  target: text('target').notNull(),
  source: text('source').notNull(),
  actorId: integer('actor_id').notNull(),
  score: integer('score').notNull(),
  grade: text('grade').notNull(),
  headersJson: text('headers_json').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const slFindings = table('sl_findings', {
  id: text('id').primaryKey(),
  target: text('target').notNull(),
  actorId: integer('actor_id').notNull(),
  code: text('code').notNull(),
  severity: text('severity').notNull(),
  title: text('title').notNull(),
  detail: text('detail').notNull(),
  remediation: text('remediation').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const slAuditLog = table('sl_audit_log', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  decision: text('decision').notNull(),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
