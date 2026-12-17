import { db, fetch, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { advisories, assets } from '../schema.js';
import { openFindings } from '../lib/store.js';
import { CVE_RE, cvssFromNvd, nvdUrl } from '../lib/triage.js';

/** Score from NVD; a refusal (rate limit, outage) leaves the score unknown, which alerts as critical. */
async function nvdScore(cveId) {
  try {
    const res = await fetch(nvdUrl(cveId), { headers: { 'user-agent': 'workers-lab-fw-patch-triage-tgcloud/1.0' } });
    return res.ok ? cvssFromNvd(await res.json()) : null;
  } catch {
    return null;
  }
}

/** Queued by pollKev: score each advisory, open findings on matching assets, then queue the alerts once. */
export default async function ({ ids, alert }) {
  let opened = 0;
  for (const cveId of (Array.isArray(ids) ? ids : []).filter((id) => CVE_RE.test(String(id))).slice(0, 5)) {
    let adv = await db.select().from(advisories).where(eq(advisories.cveId, cveId)).get();
    if (!adv) continue;
    if (adv.cvss === null || adv.cvss === undefined) {
      const cvss = await nvdScore(cveId);
      if (cvss !== null) {
        adv = { ...adv, cvss };
        await db.insert(advisories).values(adv).onConflictDoUpdate({ target: advisories.cveId, set: { cvss } }).run();
      }
    }
    const list = await db.select().from(assets).where(eq(assets.vendor, adv.vendor)).all();
    opened += (await openFindings(adv, list, alert ? 0 : 1)).length;
  }
  if (alert && opened) await tasks.enqueue('alert', {});
}
