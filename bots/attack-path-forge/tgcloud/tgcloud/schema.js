import { integer, table, text } from 'sdk/db';

export const scopeEntries = table('apf_scope', {
  target: text('target').primaryKey(),
  kind: text('kind').notNull(),
  label: text('label').notNull(),
  addedBy: integer('added_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const attackEdges = table('apf_edges', {
  id: text('id').primaryKey(),
  ownerId: integer('owner_id').notNull(),
  src: text('src').notNull(),
  dst: text('dst').notNull(),
  technique: text('technique').notNull(),
  tactic: text('tactic').notNull(),
  severity: text('severity').notNull(),
  status: text('status').notNull(),
  note: text('note').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const auditLogs = table('apf_audit', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  decision: text('decision').notNull(),
  reason: text('reason').notNull(),
  createdAt: integer('created_at').notNull(),
});
