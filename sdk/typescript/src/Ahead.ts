const STANDS_MS = 5_000;

export class Ahead {
  private storing = false;
  private readonly early = new Map<string, { at: number; answer: Promise<unknown>; takers: number }>();

  begin(reads: Array<() => Promise<unknown>>): void {
    this.early.clear();
    this.storing = true;
    for (const read of reads) {
      try {
        read().catch(() => undefined);
      } catch {
        continue;
      }
    }
    this.storing = false;
  }

  read<T>(what: string, ask: (isEarly: boolean) => Promise<T>): Promise<T> {
    const early = this.early.get(what);
    if (this.storing) {
      if (early) {
        early.takers += 1;
        return early.answer as Promise<T>;
      }
      const answer = ask(true);
      answer.catch(() => undefined);
      this.early.set(what, { at: Date.now(), answer, takers: 1 });
      return answer;
    }
    if (!early) return ask(false);
    early.takers -= 1;
    if (early.takers === 0) this.early.delete(what);
    if (Date.now() - early.at >= STANDS_MS) return ask(false);
    return (early.answer as Promise<T>).catch(() => ask(false));
  }

  forget(): void {
    this.early.clear();
  }
}

export function aheadOf(ctx: { ahead?: Ahead }): Ahead {
  ctx.ahead ??= new Ahead();
  return ctx.ahead;
}
