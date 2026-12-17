import { table, integer, text, real } from 'sdk/db';

// Public feed data (no personal data). cvss is null until NVD answers.
export const advisories = table('fwp_advisories', {
  cveId: text('cve_id').primaryKey(),
  vendor: text('vendor').notNull(),
  product: text('product').notNull(),
  title: text('title').notNull(),
  cvss: real('cvss'),
  ransomware: integer('ransomware').notNull(),
  added: text('added').notNull(),
  dueDate: text('due_date').notNull(),
});

// The firewall inventory of one chat: vendor, product, version, label. No IPs or host names.
export const assets = table('fwp_assets', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  vendor: text('vendor').notNull(),
  product: text('product').notNull(),
  version: text('version').notNull(),
  label: text('label').notNull(),
  createdBy: integer('created_by'),
  createdAt: integer('created_at').notNull(),
});

// One advisory on one asset; id = '<asset id>:<cve id>'. status: open | ack | patched | na.
export const findings = table('fwp_findings', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  assetId: text('asset_id').notNull(),
  cveId: text('cve_id').notNull(),
  status: text('status').notNull(),
  alerted: integer('alerted').notNull(),
  updatedBy: integer('updated_by'),
  updatedAt: integer('updated_at').notNull(),
});

export const settings = table('fwp_settings', {
  chatId: integer('chat_id').primaryKey(),
  minCvss: real('min_cvss').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

// Audit trail (who, what, when), kept 180 days; the actor is cleared by /forget.
export const events = table('fwp_events', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  actor: integer('actor'),
  action: text('action').notNull(),
  target: text('target').notNull(),
  at: integer('at').notNull(),
});
