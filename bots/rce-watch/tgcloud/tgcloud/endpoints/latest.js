import { latestAdvisories } from '../lib/config.js';

// Public feed data, but only Telegram users of this bot's Mini App can call it.
export default async function () {
  return { advisories: await latestAdvisories(10) };
}
