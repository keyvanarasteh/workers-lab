import { getRequest, approvers, APPROVALS_NEEDED } from '../lib/fe.js';
import { requestCard, tell, voteKeyboard } from '../lib/config.js';

/** Every approver except the requester gets the request with Approve / Deny buttons. */
export default async function ({ requestId }) {
  const r = await getRequest(requestId);
  if (!r || r.status !== 'pending') return;
  const text = `🔐 <b>Access request</b> (needs ${APPROVALS_NEEDED} approvals)\n${requestCard(r)}`;
  for (const id of (await approvers()).filter((a) => a !== r.requesterId).slice(0, 20)) {
    await tell(id, text, { reply_markup: voteKeyboard(r.id) });
  }
}
