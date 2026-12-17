import { table, integer, text } from 'sdk/db';
export const users = table('users', { userId: integer('user_id').primaryKey(), firstName: text('first_name'), seenAt: integer('seen_at').notNull() });
export const roeScopes = table('roe_scopes', { id: integer('id').primaryKey(), ownerId: integer('owner_id').notNull(), domain: text('domain').notNull(), note: text('note').notNull(), createdAt: integer('created_at').notNull() });
export const roeFindings = table('roe_findings', { id: integer('id').primaryKey(), ownerId: integer('owner_id').notNull(), domain: text('domain').notNull(), severity: text('severity').notNull(), title: text('title').notNull(), createdAt: integer('created_at').notNull() });
