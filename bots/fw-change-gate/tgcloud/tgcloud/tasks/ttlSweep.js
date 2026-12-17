import { runTtlSweepTask } from '../lib/store.js';

export default async function () {
  await runTtlSweepTask();
}
