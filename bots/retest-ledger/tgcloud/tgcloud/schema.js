import { table, integer, text } from 'sdk/db';

export const scope = table('rl_scope', {
  domain: text('domain').primaryKey(),
  note: text('note').notNull(),
  addedBy: integer('added_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const findings = table('rl_findings', {
  id: text('id').primaryKey(),
  title: text('title').notNull(),
  severity: text('severity').notNull(),
  checkKind: text('check_kind').notNull(),
  targetUrl: text('target_url').notNull(),
  status: text('status').notNull(),
  baselineHash: text('baseline_hash').notNull(),
  lastHash: text('last_hash').notNull(),
  lastDetail: text('last_detail').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
  checkedAt: integer('checked_at').notNull(),
});

export const runs = table('rl_runs', {
  id: text('id').primaryKey(),
  findingId: text('finding_id').notNull(),
  verdict: text('verdict').notNull(),
  evidenceHash: text('evidence_hash').notNull(),
  detail: text('detail').notNull(),
  actorId: integer('actor_id').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const audit = table('rl_audit', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
