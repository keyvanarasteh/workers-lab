import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';

export default async function setup(input = {}) {
  return runSetup(input, commands);
}
