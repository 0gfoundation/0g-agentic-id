/**
 * The status row of a turn while the agent works: a word for what it does,
 * one per turn, AgentDNA's own (an agent's mind is its DNA), how long the turn
 * has run, and how many tokens the model has written in it.
 *
 *   ⠹ Splicing… (6m 17s · ↓ 10.9k tokens · Esc to stop)
 */

/** The words a turn shows while the model thinks or writes, one picked per turn. */
export const TURN_WORDS: readonly string[] = [
  'Sequencing', 'Splicing', 'Transcribing', 'Translating', 'Folding', 'Replicating',
  'Annotating', 'Decoding', 'Encoding', 'Recombining', 'Synthesizing', 'Assembling',
  'Expressing', 'Hybridizing', 'Mapping', 'Unzipping', 'Pairing', 'Cataloguing',
  'Distilling', 'Weaving', 'Sifting', 'Untangling', 'Kneading', 'Tinkering',
];

/** One of TURN_WORDS (`rand` in [0, 1): the test's). */
export function pickTurnWord(rand: number = Math.random()): string {
  return TURN_WORDS[Math.min(TURN_WORDS.length - 1, Math.floor(rand * TURN_WORDS.length))];
}

/** How long a turn has run: `14s`, `6m 17s`, `1h 2m`. */
export function elapsedText(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

/** Output tokens as the status row says them: `↓ 812 tokens`, `↓ 10.9k tokens`; '' for none. */
export function tokensText(n: number): string {
  if (!(n > 0)) return '';
  return `↓ ${n < 1000 ? n : n < 100_000 ? `${(n / 1000).toFixed(1)}k` : `${Math.round(n / 1000)}k`} tokens`;
}

/** The output tokens of a turn's steps (0g-harness `/steps`: each model call's usage, snake_case). */
export function stepTokens(steps: ReadonlyArray<{ usage?: Record<string, number> }>): number {
  let n = 0;
  for (const s of steps) {
    const u = s.usage ?? {};
    n += Number(u.output_tokens ?? u.output ?? u.completion_tokens ?? 0) || 0;
  }
  return n;
}
