import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', '..');
const guard = (author, files) =>
  spawnSync(process.execPath, ['scripts/engine-guard.mjs', '--files', files], {
    cwd: root,
    env: { PATH: process.env.PATH, PR_AUTHOR: author },
  }).status;

test('protected paths need the maintainer; Dependabot only gets workflow and package files', () => {
  const deps = '.github/workflows/ci.yml,package-lock.json';
  assert.equal(guard('keyvanarasteh', 'workers-engine/src/index.ts'), 0);
  assert.equal(guard('dependabot[bot]', deps), 0);
  assert.equal(guard('someone', deps), 1);
  assert.equal(guard('dependabot[bot]', `${deps},scripts/validate.mjs`), 1);
});
