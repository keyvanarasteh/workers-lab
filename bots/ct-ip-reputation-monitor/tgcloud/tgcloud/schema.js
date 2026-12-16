import { table, integer, text } from 'sdk/db';

export const ctDomains = table('ct_domains', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  rootDomain: text('root_domain').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const ctSubdomains = table('ct_subdomains', {
  id: text('id').primaryKey(),
  chatId: integer('chat_id').notNull(),
  rootDomain: text('root_domain').notNull(),
  subdomain: text('subdomain').notNull(),
  issuer: text('issuer').notNull(),
  status: text('status').notNull(),
  firstSeenAt: integer('first_seen_at').notNull(),
});

export const ctIpQuotas = table('ct_ip_quotas', {\n  id: text('id').primaryKey(),\n  userId: integer('user_id').notNull(),\n  dayKey: text('day_key').notNull(),\n  count: integer('count').notNull(),\n});\n\nexport const ctIpLookups = table('ct_ip_lookups', {
  id: text('id').primaryKey(),
  userId: integer('user_id').notNull(),
  ip: text('ip').notNull(),
  version: integer('version').notNull(),
  verdict: text('verdict').notNull(),
  org: text('org').notNull(),
  country: text('country').notNull(),
  createdAt: integer('created_at').notNull(),
});
