import { latestAdvisories, patchStats } from '../lib/store.js';

// The platform verifies the Mini App's init data first: ctx.initData.user is the caller, never the input.
// Public feed data, plus the patch status of the caller's own private-chat inventory.
export default async function (_input, ctx) {
  const user = ctx.initData.user;
  const advisories = (await latestAdvisories(15)).map((a) => ({
    cveId: a.cveId, vendor: a.vendor, product: a.product, title: a.title, cvss: a.cvss ?? null, dueDate: a.dueDate, ransomware: !!a.ransomware,
  }));
  return { advisories, stats: await patchStats(user.id) };
}
