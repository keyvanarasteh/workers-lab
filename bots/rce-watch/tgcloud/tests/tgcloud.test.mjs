import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, onFetch, queued, reset, sent, kv } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { parseKev, parseMinCvss } = await import('../tgcloud/lib/feed.js');
const { advisories, subscriptions } = await import('../tgcloud/schema.js');
const { default: pollKev } = await import('../tgcloud/tasks/pollKev.js');
const { default: notify } = await import('../tgcloud/tasks/notify.js');

beforeEach(reset);

const vuln = (cveID, name = 'Demo Remote Code Execution <x>') => ({ cveID, vulnerabilityName: name, dateAdded: '2026-12-01' });
const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });

test('parseKev keeps RCE entries only; parseMinCvss checks the range', () => {
  const items = parseKev({ vulnerabilities: [vuln('CVE-1'), vuln('CVE-2', 'Information disclosure')] });
  assert.deepEqual(items.map((i) => i.id), ['CVE-1']);
  assert.equal(parseMinCvss(''), 9.0);
  assert.equal(parseMinCvss('8.25'), 8.3);
  assert.equal(parseMinCvss('12'), null);
});

test('/subscribe refuses a non-admin and accepts an admin', async () => {
  await bot.message(msg('/subscribe'));
  assert.equal(sent()[0].text, 'Admins only.');
  assert.equal(await db.$count(subscriptions), 0);

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/subscribe 9'));
  assert.equal(await db.$count(subscriptions), 1);
});

test('first poll alerts nobody; a new entry is queued once and sent escaped', async () => {
  const feed = { vulnerabilities: [vuln('CVE-1')] };
  onFetch(() => feed);
  await pollKev();
  assert.equal(queued.length, 0);

  feed.vulnerabilities.push(vuln('CVE-2'));
  await pollKev();
  await pollKev();
  assert.deepEqual(queued, [{ name: 'notify', input: { ids: ['CVE-2'] }, options: undefined }]);
  assert.equal(await db.$count(advisories), 2);

  await db.insert(subscriptions).values([{ chatId: -100, minCvss: 9, createdAt: 0 }, { chatId: 5, minCvss: 10, createdAt: 0 }]).run();
  await notify(queued[0].input);
  assert.deepEqual(sent().map((m) => m.chat_id), [-100]);
  assert.match(sent()[0].text, /CVE-2.*[\s\S]*&lt;x&gt;/);
});
