import { table, integer, text } from 'sdk/db';

export const engagements = table('saw_engagements', {
  slug: text('slug').primaryKey(),
  name: text('name').notNull(),
  alertChat: integer('alert_chat'),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

// key = "<slug>|<value>"
export const scope = table('saw_scope', {
  key: text('key').primaryKey(),
  engagement: text('engagement').notNull(),
  kind: text('kind').notNull(),
  value: text('value').notNull(),
  addedBy: integer('added_by').notNull(),
  addedAt: integer('added_at').notNull(),
});

export const stack = table('saw_stack', {
  id: integer('id').primaryKey(),
  engagement: text('engagement').notNull(),
  asset: text('asset').notNull(),
  ecosystem: text('ecosystem').notNull(),
  pkg: text('package').notNull(),
  version: text('version').notNull(),
  tier: integer('tier').notNull(),
  addedBy: integer('added_by').notNull(),
  addedAt: integer('added_at').notNull(),
});

// pair = "<slug>|<componentId>|<vulnId>": one alert per advisory per component.
export const findings = table('saw_findings', {
  id: integer('id').primaryKey(),
  pair: text('pair').notNull().unique(),
  engagement: text('engagement').notNull(),
  componentId: integer('component_id').notNull(),
  vulnId: text('vuln_id').notNull(),
  aliases: text('aliases').notNull(),
  summary: text('summary').notNull(),
  severity: text('severity').notNull(),
  kev: integer('kev').notNull(),
  poc: integer('poc').notNull(),
  score: integer('score').notNull(),
  status: text('status').notNull(),
  firstSeen: integer('first_seen').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const kevIds = table('saw_kev', {
  cve: text('cve_id').primaryKey(),
  added: text('added').notNull(),
});

export const auditLog = table('saw_audit', {
  key: text('key').primaryKey(),
  at: integer('at').notNull(),
  actorId: integer('actor_id').notNull(),
  engagement: text('engagement'),
  action: text('action').notNull(),
  target: text('target'),
});
