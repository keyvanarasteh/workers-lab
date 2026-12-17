import { table, integer, text } from 'sdk/db';

// Evidence Vault (WPT-08). Composite keys are joined into one text key, because a query here takes one condition.
// The custody and audit tables are append-only: the bot only inserts into them; /forget and cleanup delete.

export const engagements = table('ev_engagements', {
  code: text('code').primaryKey(),
  title: text('title').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const scope = table('ev_scope', {
  key: text('key').primaryKey(), // `${code}|${target}`
  code: text('code').notNull(),
  target: text('target').notNull(),
  addedBy: integer('added_by').notNull(),
  addedAt: integer('added_at').notNull(),
});

export const items = table('ev_items', {
  id: text('id').primaryKey(),
  code: text('code').notNull(),
  target: text('target').notNull(),
  label: text('label').notNull(),
  sha256: text('sha256').notNull(),
  holder: integer('holder').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
  // 2 = the chain also binds engagement, target and label; rows without it are legacy (1)
  chainV: integer('chain_v'),
});

export const custody = table('ev_custody', {
  key: text('key').primaryKey(), // `${evidenceId}|${seq}`
  evidenceId: text('evidence_id').notNull(),
  seq: integer('seq').notNull(),
  action: text('action').notNull(),
  actor: integer('actor').notNull(),
  holder: integer('holder').notNull(),
  at: integer('at').notNull(),
  prevHash: text('prev_hash').notNull(),
  hash: text('hash').notNull(),
});

export const transfers = table('ev_transfers', {
  id: text('id').primaryKey(),
  evidenceId: text('evidence_id').notNull(),
  fromUser: integer('from_user').notNull(),
  toUser: integer('to_user').notNull(),
  expiresAt: integer('expires_at').notNull(),
});

export const audit = table('ev_audit', {
  id: text('id').primaryKey(),
  actor: integer('actor').notNull(),
  action: text('action').notNull(),
  evidenceId: text('evidence_id'),
  target: text('target'),
  outcome: text('outcome').notNull(),
  at: integer('at').notNull(),
});
