import { table, integer, text } from 'sdk/db';

export const runs = table('oslab_runs', {
  runId: text('run_id').primaryKey(),
  vmId: text('vm_id').notNull(),
  platform: text('platform').notNull(),
  eventType: text('event_type').notNull(),
  status: text('status').notNull(),
  appName: text('app_name'),
  artifactSha256: text('artifact_sha256'),
  securityScore: integer('security_score'),
  highCount: integer('high_count').notNull().default(0),
  mediumCount: integer('medium_count').notNull().default(0),
  lowCount: integer('low_count').notNull().default(0),
  summary: text('summary'),
  triageStatus: text('triage_status').notNull().default('new'),
  triagedBy: integer('triaged_by'),
  createdAt: integer('created_at').notNull(),
});

export const auditLogs = table('oslab_audit_log', {
  id: text('id').primaryKey(),
  actor: text('actor').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  outcome: text('outcome').notNull(),
  createdAt: integer('created_at').notNull(),
});
