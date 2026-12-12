import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { ENGINE_LIB, checkProject, syncLib, tgcloudProjects } from '../lib/tgcloud.mjs';

const root = resolve(import.meta.dirname, '..', '..');

test('every tgcloud project in the repository passes', () => {
  const projects = tgcloudProjects(root);
  assert.ok(projects.length >= 3);
  assert.deepEqual(projects.flatMap((p) => checkProject(root, p)), []);
});

test('catches what the platform would not accept', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tgcloud-check-'));
  try {
    cpSync(join(root, ENGINE_LIB), join(tmp, ENGINE_LIB), { recursive: true });
    mkdirSync(join(tmp, 'p', 'tgcloud', 'handlers'), { recursive: true });
    writeFileSync(join(tmp, 'p', 'tgcloud.jsonc'), '{ "name": "x", "schedules": [] }');
    writeFileSync(join(tmp, 'p', 'tgcloud', 'schema.js'), '');
    writeFileSync(join(tmp, 'p', 'tgcloud', 'handlers', 'message.js'), "import a from '../../../x.js';\nimport z from 'zod';\n");
    syncLib(tmp, 'p');
    writeFileSync(join(tmp, 'p', 'tgcloud', 'lib', 'engine', 'format.js'), '// edited');
    const errors = checkProject(tmp, 'p').join('\n');
    for (const want of [/unknown key "name"/, /not a list/, /leaves tgcloud/, /no npm packages/, /export default/, /sync-tgcloud/]) {
      assert.match(errors, want);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
