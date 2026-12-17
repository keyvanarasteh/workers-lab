import { EndpointError } from 'sdk';
import { isAdmin } from '../lib/engine/admin.js';
import { generateOriginFirewall } from '../lib/analyzer.js';
import { getActiveCidrs, recordAuditLog, requireAllowListed } from '../lib/config.js';

export default async function (input = {}, ctx) {
  const userId = ctx?.initData?.user?.id;
  if (!userId || !(await isAdmin(userId))) throw new EndpointError('Admins only.');
  const format = String(input.format ?? 'ufw').toLowerCase();
  if (!['ufw', 'nftables', 'nginx'].includes(format)) throw new EndpointError('Format must be ufw, nftables, or nginx.');
  try {
    const row = await requireAllowListed(userId, 'genfw', input.domain);
    const cidrs = await getActiveCidrs();
    const config = generateOriginFirewall(format, row.domain, cidrs);
    await recordAuditLog(userId, 'genfw', row.domain, 'ALLOW', `format=${format}`);
    return { domain: row.domain, format, config, cidrSha256: cidrs.fingerprint };
  } catch (err) {
    throw new EndpointError(err.message);
  }
}
