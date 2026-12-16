import { table, integer, text } from 'sdk/db';

export const oobScopes = table('oob_scopes', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  target: text('target').notNull(),
  kind: text('kind').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const oobTokens = table('oob_tokens', {
  tokenId: text('token_id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  kind: text('kind').notNull(),
  label: text('label').notNull(),
  scopeTarget: text('scope_target').notNull(),
  decoyValue: text('decoy_value').notNull(),
  pullKey: text('pull_key').notNull(),
  active: integer('active').notNull(),
  hitCount: integer('hit_count').notNull(),
  createdAt: integer('created_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
});

export const oobHits = table('oob_hits', {
  id: text('id').primaryKey(),
  tokenId: text('token_id').notNull(),
  chatId: integer('chat_id').notNull(),
  method: text('method').notNull(),
  sourceTag: text('source_tag').notNull(),
  note: text('note').notNull(),
  createdAt: integer('created_at').notNull(),
  dedupKey: text('dedup_key').notNull(),
  alerted: integer('alerted').notNull(),
});

export const oobAudit = table('oob_audit_log', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
