import { UserError } from '../lib/engine/validate.js';
import { evaluateRule, parseRuleSpec } from '../lib/linter.js';
import { getZoneMap } from '../lib/store.js';

export default async function (input) {
  const raw = String(input?.rule ?? '').trim();
  if (!raw) throw new UserError('Provide a rule specification.');
  const parsed = parseRuleSpec(raw);
  const zones = await getZoneMap();
  return evaluateRule(parsed, zones, { requireZones: false, requireTtl: false });
}
