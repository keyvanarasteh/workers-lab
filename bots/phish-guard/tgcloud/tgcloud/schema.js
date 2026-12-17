import { table, integer, text } from 'sdk/db';

// Phish Guard (WRK-07). No full URL, no password and no hash is stored: only host names and verdicts.

/** Admin lists: kind 'block' (always danger) or 'allow' (trusted). */
export const lists = table('pg_lists', {
  host: text('host').primaryKey(),
  kind: text('kind').notNull(),
  note: text('note'),
  addedBy: integer('added_by').notNull(),
  addedAt: integer('added_at').notNull(),
});

/** Snapshot of the public OpenPhish feed (hosts only), refreshed by the daily `feed` schedule. */
export const feed = table('pg_feed', {
  host: text('host').primaryKey(),
  seenAt: integer('seen_at').notNull(),
});

/** One row per check: who, host, verdict, score. Kept 30 days. */
export const checks = table('pg_checks', {
  id: text('id').primaryKey(),
  userId: integer('user_id').notNull(),
  host: text('host').notNull(),
  verdict: text('verdict').notNull(),
  score: integer('score').notNull(),
  at: integer('at').notNull(),
});

/** User reports, decided by an admin with inline buttons. */
export const reports = table('pg_reports', {
  id: text('id').primaryKey(),
  host: text('host').notNull(),
  reporter: integer('reporter').notNull(),
  status: text('status').notNull(), // open | blocked | ignored
  decidedBy: integer('decided_by'),
  at: integer('at').notNull(),
});

/** Awareness quiz: a running score only. */
export const quiz = table('pg_quiz', {
  userId: integer('user_id').primaryKey(),
  correct: integer('correct').notNull(),
  total: integer('total').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

/** Opt-in daily security tip. */
export const subs = table('pg_subs', {
  chatId: integer('chat_id').primaryKey(),
  userId: integer('user_id').notNull(),
  createdAt: integer('created_at').notNull(),
});
