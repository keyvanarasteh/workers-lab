import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const scopes = table('scopes', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  domain: text('domain').notNull(),
  addedAt: integer('added_at').notNull(),
});

export const findings = table('findings', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  domain: text('domain').notNull(),
  kind: text('kind').notNull(),
  summary: text('summary').notNull(),
  createdAt: integer('created_at').notNull(),
});
