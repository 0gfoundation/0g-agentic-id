import {
  StorageCardMissingError,
  StorageCardRefusedError,
  StorageRefusedError,
  AgentStorageError,
  type AgentStorageStatus,
} from '../AgentStorage';
import { giveCard, offerStorageCard, type AccountServiceAt, type CardAgent, type CardStep } from './account/cards';
import type { AccountServiceWallet } from './account/service';
import { SLOW_LINE } from './account/service';
import { MAY_OPEN, OPENED, saysYes } from './account/setup';
import { CliError } from './errors';
import { momentWords } from './moment';
import { storageCardMissingWords, storageReasonWords, storageWatchWords } from './storageWords';

const NO_CARDS_LINE = 'this attestor does not take storage allowances';

export interface StorageIo {
  ag: CardAgent & {
    agent: { listMyDeployments(): Promise<Array<{ agentId: bigint | null; sealId: string; name: string | null; phase: string; storage: { state: string; capMicros: number | null; endsAt: number | null } | null }>> };
  };
  ask: (q: string) => Promise<string>;
  say: (text: string) => void;
  findRow: (ref: string) => Promise<{ sealId: string; agentId: bigint | null; name: string | null; phase?: string } | null>;
  /** The wallet whose 0G account pays for the cards it gives. */
  wallet?: AccountServiceWallet;
  /** Whether it has an account that it signs in to (signsInToAccount). */
  signsIn: () => Promise<'yes' | 'unsure' | null>;
  accountServiceFromEnv?: () => AccountServiceAt | null;
  /** Runs these commands next, one after the other, as if typed. */
  run: (lines: string[]) => void;
  giveCard?: typeof giveCard;
  offerStorageCard?: typeof offerStorageCard;
  now?: () => number;
}

export function parseCardDollars(input: string): number {
  const t = input.trim();
  if (!/^\d+(?:\.\d{1,2})?$/.test(t)) {
    throw new CliError('BAD_FLAG', `${t ? `"${t}"` : 'nothing'} is not a monthly limit — type dollars with at most two decimals, e.g. 1.00`);
  }
  const micros = Math.round(parseFloat(t) * 1_000_000);
  if (micros <= 0) throw new CliError('BAD_FLAG', 'the monthly limit must be above $0.00');
  return micros;
}

export function dollarsOf(micros: number | null | undefined): string {
  return micros == null ? '—' : (micros / 1_000_000).toFixed(2);
}

function parseCardArgs(rest: string[]): { capMicros?: number; from?: string } | null {
  let capMicros: number | undefined;
  let from: string | undefined;
  for (const word of rest) {
    if (word.startsWith('from=')) {
      if (from !== undefined) return null;
      from = word.slice(5);
    } else {
      if (capMicros !== undefined) return null;
      try {
        capMicros = parseCardDollars(word);
      } catch {
        return null;
      }
    }
  }
  return { capMicros, from };
}

const STATE_WORDS: Record<string, string> = {
  none: 'no allowance',
  waiting: 'offer waiting',
  active: 'allowance active',
  other: "a former owner's allowance",
  ending: 'allowance ending',
  unpaid: 'unpaid',
};

export function stateInWords(state: string): string {
  return STATE_WORDS[state] ?? state;
}

/**
 * Whether an agent's own wallet pays for what it saves. It does as long as
 * the data is on the old storage: `row` says how its card stands, `needed`
 * (GET /storage/account) that the data has moved. Not read, a card that pays
 * or did pay stands for that.
 */
export function walletPaysSaves(row: { state: string } | null | undefined, needed: boolean | null | undefined): boolean {
  if (!row) return true;
  if (row.state === 'active') return false;
  return typeof needed === 'boolean' ? !needed : row.state === 'none' || row.state === 'waiting';
}

/**
 * Whether an agent's data is on the new storage already (GET /storage/account,
 * `needed`), which its row in the listing does not say. Null when no answer
 * came in time.
 */
export async function dataMovedOf(ag: { storage: { status(sealId: string): Promise<{ needed: boolean | null }> } }, sealId: string, limitMs = 4_000): Promise<boolean | null> {
  return Promise.race([
    ag.storage.status(sealId).then((r) => r.needed, () => null),
    new Promise<null>((resolve) => { setTimeout(() => resolve(null), limitMs).unref(); }),
  ]);
}

/** Without a card or with an offer nobody took, only where the data is tells who pays: the agent's own wallet, or nobody. */
export function whereDecides(state: string): boolean {
  return state === 'none' || state === 'waiting';
}

function momentOf(unixSeconds: number | null | undefined, nowMs: number): string {
  return unixSeconds == null || unixSeconds === 0 ? '—' : momentWords(unixSeconds, nowMs);
}

/** What the manager's commands say of one agent, in the words of that agent's own session. */
export function inSessionWords(text: string, id: string | number | bigint): string {
  return text
    .replace(new RegExp(`\\b(allowance|storage|stop|start) ${id}\\b`, 'g'), '/$1');
}

function gbOf(bytes: number | null | undefined): string {
  if (bytes == null) return '—';
  if (bytes > 0 && bytes < 1024) return `${bytes} bytes`;
  if (bytes > 0 && bytes < 1024 ** 2 / 10) return `${(bytes / 1024).toFixed(1)} KB`;
  const gb = bytes / 1024 ** 3;
  if (gb < 1) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${gb.toFixed(1)} GB`;
}

function nextStepOf(s: AgentStorageStatus, id: string): string | null {
  const steps: string[] = [];
  if (s.state !== 'active' && s.state !== 'waiting') steps.push(`give it an allowance from your 0G account: allowance ${id} <dollars>`);
  if (s.state !== 'active' && s.offers?.length) steps.push(`take an offer: storage ${id} accept <offer id>`);
  return steps.length ? steps.join('; or ') : null;
}

function wordsOf(e: unknown, id: string): { text: string; helps: string[] } | null {
  if (e instanceof StorageCardMissingError) {
    const words = storageCardMissingWords(e.state, { id });
    return { text: words.lead, helps: words.helps };
  }
  if (e instanceof StorageRefusedError) {
    const words = storageReasonWords(e.reason, { id, resetsAt: e.resetsAt, whose: e.whose });
    return { text: words.lead, helps: words.helps };
  }
  if (e instanceof StorageCardRefusedError) {
    const words = storageReasonWords(e.reason, { id });
    return { text: words.lead, helps: words.helps };
  }
  return null;
}

function refuseLine(io: StorageIo, e: unknown, id: string): void {
  if (e instanceof AgentStorageError && e.code === 'storage_off') {
    io.say(`${NO_CARDS_LINE}\n`);
    return;
  }
  const words = wordsOf(e, id);
  if (words) {
    io.say(`${words.text}${words.helps.length ? ` — ${words.helps.join(', ')}` : ''}\n`);
    return;
  }
  io.say(`${(e as Error).message}\n`);
}

const STEP_WORDS: Record<string, string> = {
  read: 'reading the storage account…',
  signin: 'signing in at the 0G account service…',
  slow: SLOW_LINE,
  opened: OPENED,
  change: 'changing the amount…',
  offer: 'making the offer…',
  accept: 'taking the allowance…',
};

function sayStep(io: StorageIo, step: CardStep): void {
  const line = STEP_WORDS[step];
  if (line) io.say(`${line}\n`);
}

/** Before a card: the account that pays is there, or the question says that signing in may open one. */
async function mayGive(io: StorageIo, question: (note: string) => string, declined: string): Promise<boolean> {
  const signsIn = await io.signsIn();
  if (signsIn !== null && saysYes(await io.ask(question(signsIn === 'yes' ? '' : ` (${MAY_OPEN})`)))) return true;
  io.say(`${declined}\n`);
  return false;
}

async function storageConfigOf(io: StorageIo): Promise<{ card_micros?: number; chain_id?: number } | null> {
  return (await io.ag.attestorConfig())?.storage ?? null;
}

/** `allowance [id] [dollars] [from=…]`: what an agent may spend from a 0G account, which today is on storage. */
export async function allowanceOp(io: StorageIo, args: string[]): Promise<void> {
  const words = args.filter((a) => a !== '--json');
  if (words.length < 2) return storageOp(io, args);
  let cfg: Awaited<ReturnType<typeof storageConfigOf>>;
  try {
    cfg = await storageConfigOf(io);
  } catch {
    io.say('the attestor could not be reached\n');
    return;
  }
  if (!cfg) { io.say(`${NO_CARDS_LINE}\n`); return; }
  const parsed = parseCardArgs(words.slice(1));
  if (parsed?.capMicros === undefined) { io.say(`usage: allowance ${words[0]} <dollars> [from=<0G account id>]\n`); return; }
  const { capMicros, from } = parsed;
  const resolved = await io.findRow(words[0]);
  if (!resolved) { io.say(`no agent ${words[0]} — \`list\` shows your agents\n`); return; }
  const id = resolved.agentId != null ? String(resolved.agentId) : words[0];
  const sealId = resolved.sealId as `0x${string}`;
  if (!io.wallet) { io.say('a wallet is needed to give an allowance — run `login` first\n'); return; }
  const goes = (await dataMovedOf(io.ag, sealId)) === false ? '; its data moves there at its next start and cannot go back to paying in OG' : '';
  if (!(await mayGive(io, (note) => `your 0G account pays at most $${dollarsOf(capMicros)} a month for the storage of agent ${id}${goes}${note} — sign in and give it this allowance? [y/N]: `, 'no allowance given'))) return;
  let moves: boolean;
  try {
    const service = io.accountServiceFromEnv?.() ?? undefined;
    const giver = { wallet: io.wallet, ...(from !== undefined ? { from } : {}), ...(service ? { service } : {}) };
    const result = await (io.giveCard ?? giveCard)(io.ag, sealId, giver, {
      capMicros,
      onStep: (step, detail) => {
        if (step === 'change' && detail) {
          io.say(`changes the amount from $${dollarsOf(detail.fromMicros)} to $${dollarsOf(detail.toMicros)}\n`);
          return;
        }
        sayStep(io, step);
      },
    });
    moves = result.needed === false;
    const where = moves ? 'moves its data to 0G Storage at its next start' : 'stores its data on 0G Storage';
    io.say(`allowance given — agent ${id} ${where}, paid by your 0G account (at most $${dollarsOf(result.capMicros ?? capMicros)} a month)\n`);
  } catch (e) {
    refuseLine(io, e, id);
    return;
  }
  if (moves) await askToMove(io, id, resolved.phase);
}

/** The data of an agent moves only at a start: whether to make one now. */
async function askToMove(io: StorageIo, id: string, phase: string | undefined): Promise<void> {
  if (phase !== 'running' && phase !== 'stopped') return;
  const question = phase === 'running'
    ? `move its data now? Recommended: until then its saves need OG in its own wallet. Agent ${id} restarts, and what it is doing is interrupted [Y/n]: `
    : `start agent ${id} now to move its data? Recommended; its sandbox is charged while it runs [Y/n]: `;
  const answer = (await io.ask(question)).trim();
  if (answer && !saysYes(answer)) {
    io.say(`not now — it moves at its next start${phase === 'running' ? `: stop ${id}, then start ${id}` : `: start ${id}`}\n`);
    return;
  }
  io.say(`its data moves about a minute after it runs — /storage in its session shows how much is there\n`);
  io.run(phase === 'running' ? [`stop ${id}`, `start ${id}`] : [`start ${id}`]);
}

export async function storageOp(io: StorageIo, args: string[]): Promise<void> {
  const json = args.includes('--json');
  const words = args.filter((a) => a !== '--json');
  let cfg: { card_micros?: number; chain_id?: number } | null;
  try {
    cfg = await storageConfigOf(io);
  } catch {
    io.say('the attestor could not be reached\n');
    return;
  }
  if (!cfg) { io.say(`${NO_CARDS_LINE}\n`); return; }

  if (!words.length) {
    const rows = await io.ag.agent.listMyDeployments();
    const withCards = rows.filter((r) => r.storage !== null);
    if (json) {
      io.say(`${JSON.stringify(withCards.map((r) => ({ agentId: r.agentId != null ? String(r.agentId) : null, sealId: r.sealId, name: r.name, storage: r.storage })))}\n`);
      return;
    }
    if (!withCards.length) { io.say('none of your agents keep data on 0G Storage\n'); return; }
    const moved = new Map<string, boolean | null>();
    const open = withCards.filter((r) => whereDecides(r.storage!.state));
    await Promise.all(Array.from({ length: 4 }, async () => {
      for (let r = open.shift(); r; r = open.shift()) moved.set(r.sealId, await dataMovedOf(io.ag, r.sealId));
    }));
    for (const r of withCards) {
      const ref = r.agentId != null ? String(r.agentId) : r.sealId.slice(0, 10);
      const watch = storageWatchWords({ id: ref, state: r.storage!.state, endsAt: r.storage!.endsAt, needed: moved.get(r.sealId), now: io.now?.() });
      io.say(`${ref}  ${r.name ?? '(no name)'}  ${stateInWords(r.storage!.state)}${watch ? ` — ${watch}` : ''}  $${dollarsOf(r.storage!.capMicros)} a month  ends ${momentOf(r.storage!.endsAt, io.now?.() ?? Date.now())}\n`);
    }
    return;
  }

  if (words[0] === 'offer') {
    const account = words[1];
    if (!account) { io.say('usage: storage offer <storage account id> [dollars] [from=<0G account id>]\n'); return; }
    const rest = words.slice(2);
    const parsed = parseCardArgs(rest);
    if (!parsed) { io.say('usage: storage offer <storage account id> [dollars] [from=<0G account id>]\n'); return; }
    if (!io.wallet) { io.say('a wallet is needed to offer an allowance — run `login` first\n'); return; }
    const capMicros = parsed.capMicros ?? cfg.card_micros ?? 1_000_000;
    if (!(await mayGive(io, (note) => `your 0G account offers the storage account ${account} an allowance of at most $${dollarsOf(capMicros)} a month${note} — sign in and offer it? [y/N]: `, 'no offer made'))) return;
    const service = io.accountServiceFromEnv?.() ?? undefined;
    try {
      const { offerId } = await (io.offerStorageCard ?? offerStorageCard)(io.ag, {
        account, capMicros, onStep: (step) => sayStep(io, step),
        giver: { wallet: io.wallet, ...(parsed.from !== undefined ? { from: parsed.from } : {}), ...(service ? { service } : {}) },
      });
      io.say(`offer ${offerId} — the agent's owner takes it with: storage <their agent id> accept ${offerId}\n`);
    } catch (e) {
      io.say(`${(e as Error).message}\n`);
    }
    return;
  }

  const row = words[0];
  const resolved = await io.findRow(row);
  if (!resolved) { io.say(`no agent ${row} — \`list\` shows your agents\n`); return; }
  const id = resolved.agentId != null ? String(resolved.agentId) : row;
  const sealId = resolved.sealId as `0x${string}`;

  if (words.length === 1) {
    let s: AgentStorageStatus;
    try {
      s = await io.ag.storage.status(sealId);
    } catch (e) {
      refuseLine(io, e, id);
      return;
    }
    if (json) { io.say(`${JSON.stringify(s)}\n`); return; }
    if (!s.account) { io.say(`this agent keeps its data without an allowance — give it one with: allowance ${id} <dollars>\n`); return; }
    io.say(`storage   ${s.account}\n`);
    let card = stateInWords(s.state as string).replace(/^no allowance$/, 'none').replace(/^allowance | allowance$/, '');
    if (s.capMicros != null) card += `, at most $${dollarsOf(s.capMicros)} a month; $${dollarsOf(s.usedMicros)} used this month`;
    io.say(`allowance ${card}\n`);
    io.say(`stored    ${gbOf(s.heldBytes)} of ${gbOf(s.maxBytes)}\n`);
    const nowMs = io.now?.() ?? Date.now();
    io.say(`until     ${momentOf(s.paidUntil, nowMs)}${s.keptUntil ? `; kept until ${momentOf(s.keptUntil, nowMs)}` : ''}\n`);
    io.say(`offers    ${(s.offers ?? []).map((o) => o.id).join(', ') || '(none)'}\n`);
    const next = nextStepOf(s, id);
    if (next) io.say(`next      ${next}\n`);
    return;
  }

  const sub = words[1];
  if (sub === 'open') {
    if (words.length > 2) { io.say(`usage: storage ${id} open\n`); return; }
    let s: AgentStorageStatus;
    try {
      s = await io.ag.storage.open(sealId);
    } catch (e) {
      refuseLine(io, e, id);
      return;
    }
    if (json) { io.say(`${JSON.stringify(s)}\n`); return; }
    if (!s.account) { io.say(`the attestor opened no storage account for this agent — try again in a minute\n`); return; }
    io.say(`storage   ${s.account}\n`);
    io.say(`send whoever pays: storage offer ${s.account} <dollars>\n`);
    return;
  }

  if (sub === 'accept') {
    if (!words[2] || words.length > 3) { io.say(`usage: storage ${id} accept <offer id>\n`); return; }
    if (!saysYes(await io.ask(`take the allowance offered to this agent (offer ${words[2]})? [y/N]: `))) { io.say('nothing taken\n'); return; }
    try {
      const result = await io.ag.storage.accept(sealId, words[2]);
      io.say(`allowance taken — agent ${id} has an allowance of at most $${dollarsOf(result.capMicros)} a month${result.needed === false ? '; its data moves to 0G Storage at its next start' : ''}\n`);
      if (result.needed === false) await askToMove(io, id, resolved.phase);
    } catch (e) {
      refuseLine(io, e, id);
    }
    return;
  }

  io.say(`usage: storage [id] [open | accept <offer id>] | offer <storage account id> [dollars] [from=<0G account id>]\n`);
}

/** `mayOpen`: nobody can tell whether the wallet has an account that it signs in to. */
export async function askStorageCardAtDeploy(io: { ask: (q: string) => Promise<string>; attestorConfig(): Promise<{ storage?: unknown } | null>; mayOpen?: boolean }): Promise<number | null> {
  const cfg = await io.attestorConfig().catch(() => null);
  if (!cfg?.storage) return null;
  const note = io.mayOpen ? `${MAY_OPEN[0].toUpperCase()}${MAY_OPEN.slice(1)}. ` : '';
  for (;;) {
    const answer = (await io.ask(`pay for this agent's storage from your 0G account? ${note}Type a monthly allowance in dollars, e.g. 1. It cannot go back to paying in OG later, and data that nobody pays for is deleted after a while. Enter: no, its own wallet pays its uploads in OG: `)).trim();
    if (!answer) return null;
    try {
      return parseCardDollars(answer);
    } catch { continue; }
  }
}

/** What a run costs that keeps its data without a card. */
const OWN_WALLET_LINE = 'without an allowance its saves need OG in its own wallet: /topup';

/** Before the container of a new agent is asked for: how its storage card
 *  stands (deployWithInference). A card that is late is told when it comes. */
export async function cardBeforeStart(
  io: { say: (t: string) => void },
  outcome: Promise<AgentStorageStatus>,
  p: { agentId: string; sealId: string; capMicros: number | null; card: 'given' | 'refused' | 'late' },
): Promise<void> {
  if (p.card !== 'late') { await deployCardEnd(io, outcome, { ...p, firstRun: true }); return; }
  io.say(`the storage allowance is not through after a minute — the agent starts without it; ${OWN_WALLET_LINE}\n`);
  void deployCardEnd(io, outcome, p);
}

export async function deployCardEnd(
  io: { say: (t: string) => void },
  outcome: Promise<AgentStorageStatus>,
  p: { agentId: string; sealId: string; capMicros: number | null; firstRun?: boolean },
): Promise<void> {
  try {
    const s = await outcome;
    const where = p.firstRun ? ' — its data is on 0G Storage from its first run' : s.needed === false ? ' — the data moves there at the agent\'s next start' : '';
    io.say(`storage allowance given${where} (agent ${p.agentId})\n`);
  } catch (e) {
    refusedCard(io, e, p.agentId);
    if (p.firstRun) io.say(`${OWN_WALLET_LINE}\n`);
  }
}

function refusedCard(io: { say: (t: string) => void }, e: unknown, id: string): void {
  const words = wordsOf(e, id);
  if (words) {
    io.say(`no storage allowance — ${words.text}${words.helps.length ? ` (${words.helps.join(', ')})` : ''}${words.helps.includes('its owner has to help') ? '' : ` — give one later with: allowance ${id} <dollars>`}\n`);
    return;
  }
  if (e instanceof AgentStorageError && e.code === 'storage_off') {
    io.say(`${NO_CARDS_LINE}\n`);
    return;
  }
  io.say(`no storage allowance — ${(e as Error).message}; give one later with: allowance ${id} <dollars>\n`);
}

export function accountServiceFromEnv(env: NodeJS.ProcessEnv = process.env): AccountServiceAt | null {
  const url = env.AGENTDNA_ACCOUNT_URL?.trim();
  const domain = env.AGENTDNA_ACCOUNT_DOMAIN?.trim();
  if (!url && !domain) return null;
  if (!url) throw new CliError('BAD_FLAG', 'AGENTDNA_ACCOUNT_DOMAIN is set without AGENTDNA_ACCOUNT_URL — set both or neither');
  if (!domain) throw new CliError('BAD_FLAG', 'AGENTDNA_ACCOUNT_URL is set without AGENTDNA_ACCOUNT_DOMAIN — set both or neither');
  return { url, signinDomain: domain };
}
