import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { auditSpecText, fetchPassiveSpec, normalizeSpecName, validateInScopeUrl } from '../lib/auditor.js';
import { listScopePatterns, persistAudit, recordAudit } from '../lib/store.js';

export default async function (input, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) {
    throw new EndpointError('Admins only.');
  }
  try {
    const specName = normalizeSpecName(input?.name ?? 'pasted-spec');
    let specText = typeof input?.specText === 'string' ? input.specText.trim() : '';
    const rawUrl = typeof input?.url === 'string' ? input.url.trim() : '';
    let sourceUrl = '';

    if (!specText && rawUrl) {
      const scopes = await listScopePatterns(userId);
      const check = validateInScopeUrl(rawUrl, scopes);
      if (!check.ok) {
        await recordAudit(userId, userId, 'miniapp_audit', rawUrl, 'scope_refused', check.reason ?? '');
        throw new EndpointError(check.reason ?? 'Scope refused.');
      }
      const fetched = await fetchPassiveSpec(rawUrl, scopes);
      specText = fetched.text;
      sourceUrl = fetched.url;
    }
    if (!specText) throw new EndpointError('Provide specText or an allow-listed url.');

    const result = auditSpecText(specText);
    const { diff } = await persistAudit(userId, specName, sourceUrl, result);
    await recordAudit(userId, userId, 'miniapp_audit', sourceUrl || `offline:${specName}`, 'ok', `findings=${result.findings.length}`);
    return { specName, specHash: result.specHash, summary: result.summary, findings: result.findings, diff };
  } catch (e) {
    if (e instanceof EndpointError) throw e;
    throw new EndpointError(e?.message || 'Audit failed.');
  }
}
