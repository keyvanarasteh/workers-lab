import { db, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { slScope } from '../schema.js';
import { analyzePassiveSurface, fetchPassiveHeaders } from '../lib/analyzer.js';
import { persistAnalysis } from '../lib/config.js';

export default async function () {
  const rows = await db.select().from(slScope).where(eq(slScope.kind, 'domain')).limit(4).all();
  for (const row of rows) {
    const headers = await fetchPassiveHeaders(`https://${row.entry}/`);
    const report = analyzePassiveSurface(row.entry, headers);
    const ids = await persistAnalysis(row.addedBy, row.entry, 'passive_get', report);
    const regressed = row.lastScore != null && report.score < row.lastScore;
    const severe = report.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    if (regressed || (row.lastScore == null && severe)) {
      await tasks.enqueue('alert', {
        kind: 'drift',
        target: row.entry,
        previousScore: row.lastScore,
        score: report.score,
        grade: report.grade,
        topFinding: report.findings[0]?.title ?? 'Passive posture regression',
        findingId: ids[0],
      });
    }
  }
}
