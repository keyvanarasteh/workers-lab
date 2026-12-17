import { table, integer, text } from 'sdk/db';

export const users = table('users', {
  userId: integer('user_id').primaryKey(),
  firstName: text('first_name'),
  seenAt: integer('seen_at').notNull(),
});

export const fcgZones = table('fcg_zones', {
  name: text('name').primaryKey(),
  cidr: text('cidr').notNull(),
  trust: text('trust').notNull(),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const fcgRequests = table('fcg_requests', {
  id: text('id').primaryKey(),
  requesterId: integer('requester_id').notNull(),
  chatId: integer('chat_id').notNull(),
  vendor: text('vendor').notNull(),
  action: text('action').notNull(),
  srcCidr: text('src_cidr').notNull(),
  dstCidr: text('dst_cidr').notNull(),
  proto: text('proto').notNull(),
  portSpec: text('port_spec').notNull(),
  zoneIn: text('zone_in').notNull(),
  zoneOut: text('zone_out').notNull(),
  wafProtected: integer('waf_protected').notNull(),
  ttlHours: integer('ttl_hours').notNull(),
  reason: text('reason').notNull(),
  ruleHash: text('rule_hash').notNull(),
  riskScore: integer('risk_score').notNull(),
  severity: text('severity').notNull(),
  requiredApprovals: integer('required_approvals').notNull(),
  status: text('status').notNull(),
  createdAt: integer('created_at').notNull(),
  approvedAt: integer('approved_at'),
  expiresAt: integer('expires_at'),
  closedAt: integer('closed_at'),
});

export const fcgFindings = table('fcg_findings', {
  id: text('id').primaryKey(),
  requestId: text('request_id').notNull(),
  code: text('code').notNull(),
  severity: text('severity').notNull(),
  points: integer('points').notNull(),
  message: text('message').notNull(),
});

export const fcgApprovals = table('fcg_approvals', {
  id: text('id').primaryKey(),
  requestId: text('request_id').notNull(),
  adminId: integer('admin_id').notNull(),
  decision: text('decision').notNull(),
  note: text('note').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const fcgAuditLogs = table('fcg_audit_logs', {
  id: text('id').primaryKey(),
  actorId: integer('actor_id').notNull(),
  action: text('action').notNull(),
  requestId: text('request_id'),
  severity: text('severity'),
  detail: text('detail').notNull(),
  createdAt: integer('created_at').notNull(),
});
