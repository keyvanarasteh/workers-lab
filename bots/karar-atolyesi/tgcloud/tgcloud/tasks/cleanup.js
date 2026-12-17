import { sweep } from '../lib/store.js';
export default async function cleanup() { await sweep(); }
