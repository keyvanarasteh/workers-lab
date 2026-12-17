import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';

// Run once after `tgcloud push`:
// npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
export default async function (input) {
  await runSetup(input, commands);
}
