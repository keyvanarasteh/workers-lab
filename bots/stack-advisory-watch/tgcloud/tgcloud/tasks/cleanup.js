import { retention } from '../lib/store.js';

// Daily (tgcloud.jsonc): findings untouched for 90 days and audit rows older than 90 days.
export default async function () {
  await retention();
}
