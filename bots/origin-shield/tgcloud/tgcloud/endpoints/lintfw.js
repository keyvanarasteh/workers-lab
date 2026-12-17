import { EndpointError } from 'sdk';
import { lintFirewallConfig } from '../lib/analyzer.js';

export default async function (input = {}) {
  try {
    return lintFirewallConfig(input.rules);
  } catch (err) {
    throw new EndpointError(err.message);
  }
}
