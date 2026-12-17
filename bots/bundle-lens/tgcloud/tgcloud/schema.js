import { table, integer, text } from 'sdk/db';

export const scopes = table('bl_scope', {
  domain: text('domain').primaryKey(),
  addedBy: integer('added_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const targets = table('bl_targets', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  url: text('url').notNull(),
  host: text('host').notNull(),
  addedBy: integer('added_by').notNull(),
  lastSha256: text('last_sha256'),
  lastSize: integer('last_size').notNull(),
  lastStatus: integer('last_status').notNull(),
  sourcemapUrl: text('sourcemap_url'),
  sourcemapExposed: integer('sourcemap_exposed').notNull(),
  driftCount: integer('drift_count').notNull(),
  lastScannedAt: integer('last_scanned_at'),
  createdAt: integer('created_at').notNull(),
});

export const findings = table('bl_findings', {
  id: text('id').primaryKey(),
  targetId: text('target_id'),
  chatId: integer('chat_id').notNull(),
  url: text('url').notNull(),
  category: text('category').notNull(),
  ruleId: text('rule_id').notNull(),
  severity: text('severity').notNull(),
  lineNo: integer('line_no').notNull(),
  maskedPreview: text('masked_preview').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const auditLogs = table('bl_audit_log', {
  id: text('id').primaryKey(),
  actorId: text('actor_id').notNull(),
  chatId: integer('chat_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  outcome: text('outcome').notNull(),
  createdAt: integer('created_at').notNull(),
});
