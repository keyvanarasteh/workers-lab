import { table, integer, text } from 'sdk/db';

export const hubTasks = table('hub_tasks', {
  id: text('id').primaryKey(),
  course: text('course').notNull(),
  title: text('title').notNull(),
  goal: text('goal').notNull(),
  status: text('status').notNull(),
  github: text('github'),
});

export const hubWatches = table('hub_watches', {
  userId: integer('user_id').primaryKey(),
  githubHandle: text('github_handle').notNull(),
});
