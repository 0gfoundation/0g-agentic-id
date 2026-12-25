import { SandboxSellerError, accountAnswerOf } from './SandboxSeller';
import { httpRefusal } from './AttestorClient';

export interface SandboxOffer {
  snapshot: string;
  hourlyMicros: number | null;
  stoppedHourlyMicros: number | null;
  providers: number;
}

export class SandboxOfferError extends Error {
  constructor() {
    super("no sandbox provider offers this agent's image for a 0G account at the moment; try again later");
    this.name = 'SandboxOfferError';
  }
}

export function assertMaxHourlyMicros(value: number | undefined, what: string): void {
  if (value === undefined) return;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${what}: maxHourlyMicros is a whole number from 1 to 9007199254740991, got ${String(value)}`);
  }
}

export async function sandboxOffer(attestorUrl: string, opts: { snapshot?: string; timeoutMs?: number } = {}): Promise<SandboxOffer> {
  const base = attestorUrl.replace(/\/$/, '');
  const q = opts.snapshot ? `?snapshot=${encodeURIComponent(opts.snapshot)}` : '';
  const fromEnv = Number((globalThis.process?.env as Record<string, string | undefined> | undefined)?.AGENTIC_SANDBOX_OFFER_TIMEOUT_MS);
  const timeoutMs = opts.timeoutMs ?? (Number.isSafeInteger(fromEnv) && fromEnv > 0 ? fromEnv : 10_000);
  const res = await fetch(`${base}/sandbox-offer${q}`, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    const mapped = accountAnswerOf(res.status, text, (action, way, message) =>
      new SandboxSellerError('sandbox_broker_unavailable', message));
    if (mapped) throw mapped;
    throw httpRefusal('/sandbox-offer', res.status, text);
  }
  const d = await res.json().catch(() => { throw new Error('/sandbox-offer answered no JSON'); }) as { snapshot?: unknown; hourly_micros?: unknown; stopped_hourly_micros?: unknown; providers?: unknown };
  const whole = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);
  return {
    snapshot: typeof d.snapshot === 'string' ? d.snapshot : '',
    hourlyMicros: whole(d.hourly_micros),
    stoppedHourlyMicros: whole(d.stopped_hourly_micros),
    providers: typeof d.providers === 'number' && Number.isSafeInteger(d.providers) && d.providers >= 0 ? d.providers : 0,
  };
}

export function defaultMaxHourlyMicros(offer: SandboxOffer): number {
  if (offer.hourlyMicros === null) throw new SandboxOfferError();
  return Math.max(1, Math.ceil(offer.hourlyMicros * 1.5));
}
