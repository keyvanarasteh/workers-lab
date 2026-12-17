import { db } from 'sdk';
import { asaSpecs } from '../schema.js';
import { auditSpecText, fetchPassiveSpec, validateInScopeUrl } from '../lib/auditor.js';
import { listScopePatterns, persistAudit, recordAudit } from '../lib/store.js';

export default async function () {
  const specs = (await db.select().from(asaSpecs).limit(20).all()).filter((s) => Boolean(s.sourceUrl));
  let checked = 0;
  let skipped = 0;

  for (const spec of specs) {
    const scopes = await listScopePatterns(spec.ownerId);
    const check = validateInScopeUrl(spec.sourceUrl, scopes);
    if (!check.ok) {
      skipped += 1;
      await recordAudit(spec.ownerId, 0, 'cron_drift', spec.sourceUrl, 'scope_refused', check.reason ?? '');
      continue;
    }
    try {
      const fetched = await fetchPassiveSpec(spec.sourceUrl, scopes);
      const result = auditSpecText(fetched.text);
      checked += 1;
      if (result.specHash !== spec.lastHash) {
        await persistAudit(spec.ownerId, spec.name, spec.sourceUrl, result);
        await recordAudit(spec.ownerId, 0, 'cron_drift', spec.sourceUrl, 'drift_detected', result.specHash.slice(0, 12));
      } else {
        await recordAudit(spec.ownerId, 0, 'cron_drift', spec.sourceUrl, 'unchanged', result.specHash.slice(0, 12));
      }
    } catch (e) {
      skipped += 1;
      await recordAudit(spec.ownerId, 0, 'cron_drift', spec.sourceUrl, 'error', String(e?.message ?? e).slice(0, 160));
    }
  }
  return { checked, skipped };
}
