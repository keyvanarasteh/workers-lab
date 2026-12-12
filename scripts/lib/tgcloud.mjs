/**
 * Checks a Telegram Serverless project against what the platform accepts, without a bot token,
 * and keeps the copies of the shared library identical to their source.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

export const ENGINE_LIB = join('workers-engine-tgcloud', 'tgcloud', 'lib');
const MODULE_DIRS = ['lib', 'handlers', 'endpoints', 'tasks'];

const jsFiles = (dir) =>
  existsSync(dir)
    ? readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
        e.isDirectory() ? jsFiles(join(dir, e.name)) : e.name.endsWith('.js') ? [join(dir, e.name)] : [],
      )
    : [];

/** Every tgcloud project in the repository, as paths relative to `root`. */
export function tgcloudProjects(root) {
  const bots = existsSync(join(root, 'bots')) ? readdirSync(join(root, 'bots')).map((b) => join('bots', b, 'tgcloud')) : [];
  return [join('lab', 'hub', 'tgcloud'), ...bots].filter((p) => existsSync(join(root, p)));
}

export function checkProject(root, project) {
  const errors = [];
  const dir = join(root, project);
  const fail = (file, what) => errors.push(`${join(project, file)}: ${what}`);
  const modules = join(dir, 'tgcloud');

  let config = {};
  try {
    const text = readFileSync(join(dir, 'tgcloud.jsonc'), 'utf8');
    config = JSON.parse(text.replace(/^\s*\/\/.*$/gm, ''));
  } catch (e) {
    fail('tgcloud.jsonc', `cannot be read (${e.message})`);
  }
  for (const key of Object.keys(config)) {
    if (!['$schema', 'static', 'schedules'].includes(key)) fail('tgcloud.jsonc', `unknown key "${key}" (only static and schedules)`);
  }
  if (Array.isArray(config.schedules)) fail('tgcloud.jsonc', '"schedules" is an object keyed by name, not a list');
  for (const [name, s] of Object.entries(Array.isArray(config.schedules) ? {} : (config.schedules ?? {}))) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) fail('tgcloud.jsonc', `bad schedule name "${name}"`);
    if (!existsSync(join(modules, 'tasks', `${s.task}.js`))) fail('tgcloud.jsonc', `schedule "${name}": no tasks/${s.task}.js`);
    if (String(s.cron).trim().split(/\s+/).length !== 5) fail('tgcloud.jsonc', `schedule "${name}": cron needs 5 fields`);
  }
  const source = typeof config.static === 'string' ? config.static : config.static?.source;
  if (source && !existsSync(join(dir, source, 'index.html'))) fail('tgcloud.jsonc', `static folder "${source}" has no index.html`);

  if (!existsSync(join(modules, 'schema.js'))) fail('tgcloud/schema.js', 'missing');
  for (const file of jsFiles(modules)) {
    const rel = relative(dir, file);
    const parts = relative(modules, file).split(/[\\/]/);
    if (parts.length === 1 ? parts[0] !== 'schema.js' : !MODULE_DIRS.includes(parts[0])) fail(rel, 'is never deployed');
    if (parts.length > 2 && parts[0] !== 'lib') fail(rel, 'only lib/ may have subfolders');
    const code = readFileSync(file, 'utf8');
    if (parts.length === 2 && parts[0] !== 'lib' && !/^export default\b/m.test(code)) fail(rel, 'needs an export default');
    for (const [, spec] of code.matchAll(/^\s*(?:import|export)\b[^'";]*?from\s*['"]([^'"]+)['"]/gm)) {
      if (spec === 'sdk' || spec.startsWith('sdk/')) continue;
      const target = resolve(dirname(file), spec);
      if (!spec.startsWith('.')) fail(rel, `cannot import "${spec}": there are no npm packages`);
      else if (relative(modules, target).startsWith('..')) fail(rel, `"${spec}" leaves tgcloud/, so it is not deployed`);
      else if (!spec.endsWith('.js') || !existsSync(target)) fail(rel, `"${spec}" does not resolve (relative imports need .js)`);
    }
  }

  const copy = join(modules, 'lib', 'engine');
  if (existsSync(copy)) {
    const names = new Set([...readdirSync(join(root, ENGINE_LIB)), ...readdirSync(copy)]);
    for (const name of names) {
      const read = (p) => (existsSync(p) ? readFileSync(p, 'utf8') : null);
      if (read(join(root, ENGINE_LIB, name)) !== read(join(copy, name))) {
        fail(join('tgcloud', 'lib', 'engine', name), 'differs from the shared library; run `npm run sync-tgcloud`');
      }
    }
  }
  return errors;
}

/** Replace a project's `tgcloud/lib/engine/` with the shared library. */
export function syncLib(root, project) {
  const copy = join(root, project, 'tgcloud', 'lib', 'engine');
  rmSync(copy, { recursive: true, force: true });
  mkdirSync(copy, { recursive: true });
  for (const name of readdirSync(join(root, ENGINE_LIB))) {
    writeFileSync(join(copy, name), readFileSync(join(root, ENGINE_LIB, name)));
  }
}
