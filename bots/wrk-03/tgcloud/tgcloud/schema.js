import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const domains = table('domains', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  domain: text('domain').notNull(),
  addedAt: integer('added_at').notNull(),
});

export const postureLogs = table('posture_logs', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  domain: text('domain').notNull(),
  hdrGrade: text('hdr_grade').notNull(),
  dnsSummary: text('dns_summary').notNull(),
  checkedAt: integer('checked_at').notNull(),
});
