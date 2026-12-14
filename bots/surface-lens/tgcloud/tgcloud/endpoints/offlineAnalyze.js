import { EndpointError } from 'sdk';
import { analyzePassiveSurface, parseRawHeaders } from '../lib/analyzer.js';

export default async function (input = {}) {
  try {
    const headers = parseRawHeaders(input.rawHeaders);
    return analyzePassiveSurface('offline-sandbox', headers);
  } catch (err) {
    throw new EndpointError(err.message);
  }
}
