/** The part of `sdk` this repository uses, with every call recorded. */
import { db } from './fake-db.mjs';
export { db };

export class BotApiError extends Error {}
export class EndpointError extends Error {
  constructor(description, parameters) {
    super(description);
    this.parameters = parameters;
  }
}

/** Every Bot API call, in order, as `[method, params]`. */
export const calls = [];
export const api = new Proxy({}, { get: (_, method) => async (params) => (calls.push([method, params]), {}) });
export const sent = () => calls.filter(([m]) => m === 'sendMessage').map(([, p]) => p);

const store = () => {
  const map = new Map();
  return {
    map,
    get: async (k) => (map.has(k) ? structuredClone(map.get(k)) : null),
    set: async (k, v) => (map.set(k, structuredClone(v)), true),
    add: async (k, v) => (map.has(k) ? false : (map.set(k, v), true)),
    incr: async (k, delta = 1) => (map.set(k, (map.get(k) ?? 0) + delta), map.get(k)),
    delete: async (k) => map.delete(k),
  };
};
export const kv = store();
export const cache = store();

export const queued = [];
export const tasks = { enqueue: async (name, input = {}, options) => void queued.push({ name, input, options }) };

let responder = null;
export const onFetch = (fn) => (responder = fn);
export const fetch = async (url) => {
  const body = await responder?.(url);
  return { ok: body !== undefined, status: body === undefined ? 404 : 200, json: async () => structuredClone(body) };
};

export function reset() {
  db.reset();
  kv.map.clear();
  cache.map.clear();
  calls.length = 0;
  queued.length = 0;
  responder = null;
}
