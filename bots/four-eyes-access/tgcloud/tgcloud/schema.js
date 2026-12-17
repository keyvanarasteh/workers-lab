import { table, integer, text } from 'sdk/db';

export const resources = table('fe_resources', {
  name: text('name').primaryKey(),
  description: text('description').notNull(),
  maxMinutes: integer('max_minutes').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

// One request and, once approved, the grant. Status only moves forward; it is changed with an upsert on the id.
export const requests = table('fe_requests', {
  id: integer('id').primaryKey(),
  requesterId: integer('requester_id').notNull(),
  resource: text('resource').notNull(),
  minutes: integer('minutes').notNull(),
  reason: text('reason').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
  decidedAt: integer('decided_at'),
  expiresAt: integer('expires_at'),
});

// key = "<requestId>:<approverId>": one vote per approver per request.
export const votes = table('fe_votes', {
  key: text('key').primaryKey(),
  requestId: integer('request_id').notNull(),
  approverId: integer('approver_id').notNull(),
  decision: text('decision').notNull(),
  at: integer('at').notNull(),
});

// Insert-only from the code; tasks/cleanup removes rows after 90 days.
export const auditLog = table('fe_audit', {
  key: text('key').primaryKey(),
  at: integer('at').notNull(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  requestId: integer('request_id'),
  resource: text('resource'),
  detail: text('detail'),
});
