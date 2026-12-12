import { listTasks, requestRefresh, watchedHandle } from '../lib/catalog.js';

export default async function (input, ctx) {
  const items = await listTasks();
  if (!items.length) await requestRefresh();
  return {
    github: await watchedHandle(ctx.initData.user.id),
    items: items.map(({ id, course, title, status, github }) => ({ id, course, title, status, github })),
  };
}
