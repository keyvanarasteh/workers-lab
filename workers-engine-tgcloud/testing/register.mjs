/**
 * Lets `node --test` load tgcloud modules: `sdk` and `sdk/db` resolve to in-memory fakes.
 * Import this first, then load the modules under test with `await import()`.
 */
import { registerHooks } from 'node:module';

const fakes = {
  sdk: new URL('./fake-sdk.mjs', import.meta.url).href,
  'sdk/db': new URL('./fake-db.mjs', import.meta.url).href,
};

registerHooks({
  resolve(specifier, context, nextResolve) {
    return fakes[specifier] ? { url: fakes[specifier], shortCircuit: true } : nextResolve(specifier, context);
  },
});

export * from './fake-sdk.mjs';
