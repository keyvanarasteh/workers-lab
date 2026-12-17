import { integer, table, text } from 'sdk/db';

// Foreign keys are not supported in Telegram Serverless (PRAGMA foreign_keys = OFF).
export const policies = table('skillwall_policy', {
  id: integer('id').primaryKey(),
  json: text('json').notNull(),
  updatedBy: integer('updated_by'),
  updatedAt: integer('updated_at').notNull(),
});

export const allowlist = table('skillwall_allowlist', {
  host: text('host').primaryKey(),
  addedBy: integer('added_by'),
  addedAt: integer('added_at').notNull(),
});

export const inspections = table('skillwall_inspections', {
  id: text('id').primaryKey(),
  userId: integer('user_id'),
  source: text('source').notNull(),
  name: text('name').notNull(),
  kind: text('kind').notNull(),
  decision: text('decision').notNull(),
  risk: integer('risk').notNull(),
  capabilities: text('capabilities').notNull(),
  findings: text('findings').notNull(),
  size: integer('size').notNull(),
  createdAt: integer('created_at').notNull(),
});
