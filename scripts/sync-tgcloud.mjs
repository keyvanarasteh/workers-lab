#!/usr/bin/env node
/**
 * Copies the shared tgcloud library into every project's tgcloud/lib/engine/. Telegram Serverless
 * deploys only what is inside tgcloud/, so a project cannot import it from outside.
 */
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { syncLib, tgcloudProjects } from './lib/tgcloud.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
for (const project of tgcloudProjects(root)) {
  syncLib(root, project);
  console.log(`synced ${project}`);
}
