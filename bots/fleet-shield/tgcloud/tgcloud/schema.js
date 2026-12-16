import { table, integer, text } from 'sdk/db';

export const servers = table('fs_servers', {
  name: text('name').primaryKey(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
  lastSeenAt: integer('last_seen_at').notNull(),
});

export const bans = table('fs_bans', {
  target: text('target').primaryKey(),
  reason: text('reason').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
});

export const reports = table('fs_reports', {
  id: text('id').primaryKey(),
  server: text('server').notNull(),
  ip: text('ip').notNull(),
  jail: text('jail').notNull(),
  status: text('status').notNull(),
  reportedBy: integer('reported_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const allowlist = table('fs_allowlist', {
  cidr: text('cidr').primaryKey(),
  note: text('note').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const audit = table('fs_audit', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  createdAt: integer('created_at').notNull(),
});
