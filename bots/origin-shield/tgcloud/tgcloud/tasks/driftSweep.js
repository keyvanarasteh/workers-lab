import { cache, db, tasks } from 'sdk';
import { desc } from 'sdk/db';
import { osAudits, osCidrSnapshots, osDomains } from '../schema.js';
import {
  analyzeCloaking, buildCidrBundle, collectPassivePosture, DEFAULT_CF_IPV4, DEFAULT_CF_IPV6,
} from '../lib/analyzer.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const uid = (p) => `${p}:${Date.now()}:${Math.floor(Math.random() * 1e6)}`;

export default async function () {
  const now = nowSec();
  const bundle = buildCidrBundle(DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, now);
  await cache.set('os:cf:cidrs', bundle, { ttl: 12 * 3600 });

  const prev = await db.select().from(osCidrSnapshots).orderBy(desc(osCidrSnapshots.createdAt)).limit(1).get();
  if (!prev || prev.fingerprint !== bundle.fingerprint) {
    await db
      .insert(osCidrSnapshots)
      .values({
        id: uid('cidr'),
        fingerprint: bundle.fingerprint,
        ipv4Count: bundle.ipv4.length,
        ipv6Count: bundle.ipv6.length,
        cidrsJson: JSON.stringify({ ipv4: bundle.ipv4, ipv6: bundle.ipv6 }),
        createdAt: now,
      })
      .run();
    if (prev) {
      await tasks.enqueue('alert', {
        kind: 'cidr_drift',
        previousSha: prev.fingerprint,
        currentSha: bundle.fingerprint,
        ipv4Count: bundle.ipv4.length,
        ipv6Count: bundle.ipv6.length,
      });
    }
  }

  const domains = await db.select().from(osDomains).limit(5).all();
  for (const row of domains) {
    if ((row.mutedUntil ?? 0) > now) continue;
    const { dns, edge } = await collectPassivePosture(row.domain);
    const report = analyzeCloaking(row.domain, dns, edge, bundle);
    await db
      .insert(osAudits)
      .values({
        id: uid('aud'),
        domain: row.domain,
        actorId: row.addedBy,
        score: report.score,
        grade: report.grade,
        cloaked: report.cloaked ? 1 : 0,
        findingsJson: JSON.stringify(report.findings),
        createdAt: now,
      })
      .run();
    await db
      .insert(osDomains)
      .values({ ...row, lastScore: report.score, lastGrade: report.grade, updatedAt: now })
      .onConflictDoUpdate({
        target: osDomains.domain,
        set: { lastScore: report.score, lastGrade: report.grade, updatedAt: now },
      })
      .run();

    const dropped = row.lastScore != null && report.score < row.lastScore;
    if (dropped || !report.cloaked) {
      await tasks.enqueue('alert', {
        kind: 'cloaking_regression',
        domain: row.domain,
        previousScore: row.lastScore,
        score: report.score,
        grade: report.grade,
        topFinding: report.findings[0]?.title ?? 'Origin exposure detected',
      });
    }
  }
}
