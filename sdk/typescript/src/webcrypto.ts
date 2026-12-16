/**
 * @file webcrypto.ts
 * @description WebCrypto access that works on every runtime the SDK ships to —
 * browsers, Node >= 19 (global crypto) and Node 18 (the `engines` floor, where
 * the global is absent and node:crypto must be loaded) — without a bundler
 * ever seeing a built-in module in a browser build.
 *
 * The Node fallback goes through an INDIRECT require: a bundler for the browser
 * only understands a direct `require('crypto')` call, so keeping the builtin
 * name out of one makes the fallback invisible to static analysis while
 * staying a plain CommonJS require at Node runtime.
 */

export interface WebCryptoLike {
  getRandomValues<T extends Uint8Array>(x: T): T;
  subtle?: { digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer> };
}

type RequireLike = ((id: string) => unknown) | undefined;

const nodeRequire: RequireLike =
  (globalThis as { require?: RequireLike }).require ??
  (typeof require === 'function' ? require : undefined);

/** The platform's WebCrypto: the global, else node:crypto's on Node 18. */
export function webcrypto(what: string): WebCryptoLike {
  let c = (globalThis as { crypto?: WebCryptoLike }).crypto;
  if (!c?.getRandomValues || !c?.subtle) {
    try {
      c = (nodeRequire?.('crypto') as { webcrypto?: WebCryptoLike } | undefined)?.webcrypto;
    } catch { /* keep any global half we found */ }
  }
  if (!c?.getRandomValues || !c?.subtle) {
    throw new Error(`${what}: no WebCrypto available (need a browser or Node >= 18 with crypto.webcrypto)`);
  }
  return c;
}
