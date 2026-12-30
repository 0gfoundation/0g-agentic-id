import { networkInterfaces } from 'node:os';

const KEPT_MS = 55_000;
const COLD_AFTER_MS = 50_000;
const LOOK_AGAIN_MS = 1_000;
const SLOT = Symbol.for('undici.globalDispatcher.1');

export interface Place {
  url: string;
  init?: RequestInit;
  times: number;
}

type Slots = Record<symbol, { constructor: new (options: object) => unknown } | undefined>;

export function keepConnections(): boolean {
  try {
    if (typeof globalThis.Headers !== 'function') return false;
    const slots = globalThis as unknown as Slots;
    const now = slots[SLOT];
    if (!now) return false;
    slots[SLOT] = new now.constructor({ keepAliveTimeout: KEPT_MS }) as Slots[symbol];
    return true;
  } catch {
    return false;
  }
}

function addresses(): string {
  try {
    return Object.values(networkInterfaces()).flatMap((all) => all ?? []).map((a) => a.address).sort().join(' ');
  } catch {
    return '';
  }
}

export function warmer(places: () => Promise<Place[]>, network: () => string = addresses, renew: () => unknown = keepConnections): () => void {
  let last = -Infinity;
  let looked = Date.now();
  let here = network();
  return () => {
    const now = Date.now();
    if (Math.abs(now - looked) >= LOOK_AGAIN_MS) {
      looked = now;
      const at = network();
      if (at !== here) {
        here = at;
        last = -Infinity;
        renew();
      }
    }
    if (now - last < COLD_AFTER_MS) return;
    last = now;
    void places().then((all) => Promise.all(all.flatMap(({ url, init, times }) => Array.from({ length: times }, () => touch(url, init)))))
      .catch(() => undefined);
  };
}

export function knocker(): (url: string | null) => void {
  const knocked = new Set<string>();
  return (url) => {
    if (!url || knocked.has(url)) return;
    knocked.add(url);
    void touch(`${url}/hello`);
  };
}

async function touch(url: string, init?: RequestInit): Promise<void> {
  try {
    const answer = await fetch(url, { ...init, signal: AbortSignal.timeout(5_000) });
    await answer.arrayBuffer();
  } catch {
    return;
  }
}

export function placesOf(attestorUrl: string, config: { chain_rpc?: string; sandbox_endpoint?: string } | null): Place[] {
  const at = (base: string, path: string): string => `${base.replace(/\/$/, '')}${path}`;
  const chainId = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' };
  return [
    { url: at(attestorUrl, '/health'), times: 3 },
    ...(config?.chain_rpc ? [{ url: config.chain_rpc, init: chainId, times: 2 }] : []),
    ...(config?.sandbox_endpoint ? [{ url: at(config.sandbox_endpoint, '/api/info'), times: 1 }] : []),
  ];
}
