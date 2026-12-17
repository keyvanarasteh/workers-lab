import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});
export const artifacts = table('artifacts', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  userId: integer('user_id').notNull(),
  fileName: text('file_name').notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  sha256: text('sha256').notNull(),
  createdAt: integer('created_at').notNull(),
});