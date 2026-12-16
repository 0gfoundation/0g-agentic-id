
export interface WebCryptoLike {
  getRandomValues<T extends Uint8Array>(x: T): T;
  subtle?: { digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer> };
}

type RequireLike = ((id: string) => unknown) | undefined;

const nodeRequire: RequireLike =
  (globalThis as { require?: RequireLike }).require ??
  (typeof require === 'function' ? require : undefined);

export function webcrypto(what: string): WebCryptoLike {
  let c = (globalThis as { crypto?: WebCryptoLike }).crypto;
  if (!c?.getRandomValues || !c?.subtle) {
    try {
      c = (nodeRequire?.('crypto') as { webcrypto?: WebCryptoLike } | undefined)?.webcrypto;
    } catch {}
  }
  if (!c?.getRandomValues || !c?.subtle) {
    throw new Error(`${what}: no WebCrypto available (need a browser or Node >= 18 with crypto.webcrypto)`);
  }
  return c;
}
