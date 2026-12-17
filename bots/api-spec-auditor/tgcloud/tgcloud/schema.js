import { integer, table, text } from 'sdk/db';

// Telegram Serverless SQLite tables (no foreign keys — .references() throws in tgcloud).

export const asaScopes = table('asa_scopes', {
  id: text('id').primaryKey(), // "<ownerId>:<pattern>"
  ownerId: integer('owner_id').notNull(),
  pattern: text('pattern').notNull(),
  note: text('note').notNull().default(''),
  createdAt: integer('created_at').notNull(),
});

export const asaSpecs = table('asa_specs', {
  id: text('id').primaryKey(), // "<ownerId>:<name>"
  ownerId: integer('owner_id').notNull(),
  name: text('name').notNull(),
  sourceUrl: text('source_url').notNull().default(''),
  specKind: text('spec_kind').notNull().default('openapi'),
  lastHash: text('last_hash').notNull().default(''),
  lastRunAt: integer('last_run_at').notNull().default(0),
  createdAt: integer('created_at').notNull(),
});

export const asaSnapshots = table('asa_snapshots', {
  id: text('id').primaryKey(), // "<ownerId>:<specName>:<seq>"
  ownerId: integer('owner_id').notNull(),
  specName: text('spec_name').notNull(),
  specKind: text('spec_kind').notNull(),
  specHash: text('spec_hash').notNull(),
  endpointCount: integer('endpoint_count').notNull().default(0),
  summaryJson: text('summary_json').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const asaFindings = table('asa_findings', {
  id: text('id').primaryKey(), // "<ownerId>:<specName>:<shortHash>"
  ownerId: integer('owner_id').notNull(),
  specName: text('spec_name').notNull(),
  ruleId: text('rule_id').notNull(),
  owasp: text('owasp').notNull(),
  severity: text('severity').notNull(),
  endpoint: text('endpoint').notNull(),
  title: text('title').notNull(),
  detail: text('detail').notNull(),
  remediation: text('remediation').notNull(),
  status: text('status').notNull().default('open'),
  fingerprint: text('fingerprint').notNull(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const asaAuditLogs = table('asa_audit_log', {
  id: text('id').primaryKey(),
  ownerId: integer('owner_id').notNull(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  outcome: text('outcome').notNull(),
  detail: text('detail').notNull().default(''),
  createdAt: integer('created_at').notNull(),
});
