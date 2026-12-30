const HELD_SECS = 20;
const GAP_MS = 200;

export class RowWatch {
  private seen?: string;
  private next = 0;

  constructor(private readonly url: string, private readonly lookMs: number) {}

  async look(opts: { deadline?: number; signal?: AbortSignal } = {}): Promise<Record<string, unknown> | null> {
    await sleepUntil(this.next, opts.signal);
    if (opts.signal?.aborted) return null;
    const began = Date.now();
    this.next = began + this.lookMs;
    const left = Math.ceil(((opts.deadline ?? Infinity) - began) / 1000);
    const held = this.seen === undefined ? 0 : Math.max(1, Math.min(HELD_SECS, left));
    const limit = endsAfter(10_000 + held * 1000, opts.signal);
    try {
      const res = await fetch(held ? `${this.url}?wait=${held}&seen=${this.seen}` : this.url, { signal: limit.signal });
      if (!res.ok) return null;
      const row = (await res.json()) as unknown;
      if (!row || typeof row !== 'object') return null;
      const { stamp } = row as { stamp?: unknown };
      if (typeof stamp === 'string' && /^[0-9a-f]{1,64}$/.test(stamp)) {
        if (stamp !== this.seen) this.next = Math.min(this.next, began + GAP_MS);
        this.seen = stamp;
      }
      return row as Record<string, unknown>;
    } catch {
      return null;
    } finally {
      limit.done();
    }
  }
}

function sleepUntil(at: number, signal?: AbortSignal): Promise<void> {
  const ms = at - Date.now();
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const end = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', end);
      resolve();
    };
    const timer = setTimeout(end, ms);
    signal?.addEventListener('abort', end, { once: true });
  });
}

function endsAfter(ms: number, signal?: AbortSignal): { signal: AbortSignal; done(): void } {
  const ends = new AbortController();
  const end = (): void => ends.abort();
  const timer = setTimeout(end, ms);
  signal?.addEventListener('abort', end, { once: true });
  return {
    signal: ends.signal,
    done: () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', end);
    },
  };
}
