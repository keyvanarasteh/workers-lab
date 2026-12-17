import { approvers } from '../lib/fe.js';
import { tell } from '../lib/config.js';

export default async function ({ text }) {
  for (const id of (await approvers()).slice(0, 20)) await tell(id, String(text).slice(0, 3900));
}
