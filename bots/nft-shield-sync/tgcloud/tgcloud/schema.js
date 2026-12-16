import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const blockedIps = table('blocked_ips', {
  id: integer('id').primaryKey(),
  ownerId: integer('owner_id').notNull(),
  ip: text('ip').notNull(),
  reason: text('reason').notNull(),
  expiresAt: integer('expires_at').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const auditLogs = table('audit_logs', {
  id: integer('id').primaryKey(),
  ownerId: integer('owner_id').notNull(),
  action: text('action').notNull(),
  ip: text('ip').notNull(),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
