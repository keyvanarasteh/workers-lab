import { table, integer, text } from 'sdk/db';

// Same model as the Workers D1 tables (bots/authdiff/workers/migrations/0100_authdiff.sql).
// Evidence holds only numbers and booleans: never bodies, values or tokens.

/** Scope allow-list: exact host, host:port or *.domain. Empty = every analysis refused (fail closed). */
export const adScope = table('ad_scope', {
  host: text('host').primaryKey(),
  addedBy: integer('added_by').notNull(),
  addedAt: integer('added_at').notNull(),
});

export const adRuns = table('ad_runs', {
  id: text('id').primaryKey(),
  adminId: integer('admin_id').notNull(),
  label: text('label').notNull(),
  targetHosts: text('target_hosts').notNull(),
  agent: text('agent').notNull(),
  rolesJson: text('roles_json').notNull(),
  countsJson: text('counts_json').notNull(),
  cellsJson: text('cells_json').notNull(),
  source: text('source').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const adFindings = table('ad_findings', {
  id: text('id').primaryKey(),
  runId: text('run_id').notNull(),
  adminId: integer('admin_id').notNull(),
  req: text('req').notNull(),
  verdict: text('verdict').notNull(),
  severity: text('severity').notNull(),
  owasp: text('owasp').notNull(),
  method: text('method').notNull(),
  pathTemplate: text('path_template').notNull(),
  role: text('role').notNull(),
  ownerRole: text('owner_role'),
  evidenceJson: text('evidence_json').notNull(),
  triage: text('triage').notNull(),
  createdAt: integer('created_at').notNull(),
});

/** Every target-related action and every refusal: who, what, target, result, when. */
export const adAudit = table('ad_audit', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id'),
  action: text('action').notNull(),
  target: text('target'),
  result: text('result').notNull(),
  createdAt: integer('created_at').notNull(),
});
