import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';
const { bot } = await import('../tgcloud/lib/config.js');
const { ADMIN_KEY } = await import('../tgcloud/lib/engine/admin.js');
const { roeFindings, roeScopes, users } = await import('../tgcloud/schema.js');
beforeEach(async () => { reset(); await kv.set(ADMIN_KEY, [7]); });
const msg = (text, id = 7) => ({ text, from: { id, first_name: 'Erbay' }, chat: { id, type: 'private' } });
test('roe-recon-ledger: fail-closed scope, finding, ledger and forget', async () => { await bot.message(msg('/finding example.com high SQLi')); assert.match(sent().at(-1).text, /RoE Kapsam Reddi/); assert.equal(await db.$count(roeFindings), 0); await bot.message(msg('/scope add example.com pentest-izni')); assert.equal(await db.$count(roeScopes), 1); await bot.message(msg('/finding example.com high SQLi')); assert.equal(await db.$count(roeFindings), 1); await bot.message(msg('/ledger')); assert.match(sent().at(-1).text, /Bulgu: <b>1<\/b>/); await bot.callbackQuery({ id: 'q1', data: 'forget:confirm', from: { id: 7 } }); assert.equal(await db.$count(roeScopes), 0); assert.equal(await db.$count(roeFindings), 0); assert.equal(await db.$count(users), 0); });
