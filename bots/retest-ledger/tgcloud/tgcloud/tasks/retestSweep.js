import { db, tasks } from 'sdk';
import { asc, eq, lt } from 'sdk/db';
import { audit, findings, runs } from '../schema.js';
import { nowSec, runPassiveProbe } from '../lib/ledger.js';

const KEEP_30D_SEC = 30 * 86_400;

export default async function () {
  const now = nowSec();
  const cutoff = now - KEEP_30D_SEC;

  const fixed = await db
    .select()
    .from(findings)
    .where(eq(findings.status, 'fixed'))
    .orderBy(asc(findings.checkedAt))
    .limit(5)
    .all();

  for (const f of fixed) {
    try {
      const out = await runPassiveProbe(f, 0, now);
      if (out.nextStatus === 'regressed') {
        await tasks.enqueue('alertRegression', {
          id: f.id,
          title: f.title,
          severity: f.severity,
          url: f.targetUrl,
          detail: out.detail,
          hash: out.evidenceHash,
        });
      }
    } catch (err) {
      console.warn('retestSweep skipped', f.id, String(err));
    }
  }

  await db.delete(runs).where(lt(runs.createdAt, cutoff)).run();
  await db.delete(audit).where(lt(audit.createdAt, cutoff)).run();
}
