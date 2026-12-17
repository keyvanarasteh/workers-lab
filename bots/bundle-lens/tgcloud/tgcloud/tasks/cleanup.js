import { cleanupRetention } from '../lib/scanner.js';

export default async function () {
  await cleanupRetention();
}
