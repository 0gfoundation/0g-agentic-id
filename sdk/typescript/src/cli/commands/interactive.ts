/**
 * @file interactive.ts
 * @description The default action: a two-level interactive shell.
 *
 *   L1 — manager REPL (`0g-agentdna>`): list your agents, link one, deploy a
 *        new one, configure the environment (attestor URL) and wallet.
 *   L2 — session REPL (`agent 286 ›`): chat with one agent. Esc / Ctrl-C
 *        interrupts a turn in flight; `/back` returns to L1; `/quit` exits.
 *
 * One readline drives both levels, so interrupt handling (a streaming turn's
 * AbortController) is managed in one place. Owner-key checks are LAZY: L1 is
 * reachable with only an attestor URL; `link`/`deploy` (signing operations)
 * check for a key and point you at `login` if it's missing.
 */

import * as readline from 'node:readline';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { containerUrl } from '../containerUrl';
import { SDK_VERSION } from '../../constants';
import { parseEther, keccak256, isAddress, type Address } from 'viem';
import type { AgenticID, AgentApi, ModelKeyLifecycleOpts } from '../../AgenticID';
import { StopRefusedError, StopWaitCancelledError, StopTimedOutError } from '../../AgenticID';
import { defaultMaxHourlyMicros, SandboxOfferError } from '../../SandboxOffer';
import type { AgentActivityDetail, AgentClient, AgentFile, AgentInboxMessage, AgentSession, AgentSessionMessage, AgentSessionMessages, AgentSchedule, AgentActivityInfo, AgentActivityStop, HarnessTask, HarnessTaskPlan, HarnessTaskRecord, HarnessTaskSummary, SkillProposal, SkillProposalSummary, ChatImage, ChatMessage, ChatNotice, SteerState } from '../../AgentClient';
import type { ServeProof, SignatureRecord, TaskReveal } from '../../types';
import { taskHashOf, requestUriCandidates } from '../../taskHash';
import { AGENT_FRAMEWORK } from '../../AttestorClient';
import { RowWatch } from '../../RowWatch';
import { buildClient, probeAttestor } from '../sdk';
import { saveProof, listProofs, removeProof, toServeProof, ticketDisposition, ticketRedeemable, type SavedProof } from '../proofs';
import { CliError, cancelled, cmdStep, currentSurface, isCancelled, setAgentAtHand, setSurface, shellStep, shellTo } from '../errors';
import { requireAttestorUrl } from '../env';
import { ogAmount, parseOgAmount, explainError } from '../plain';
import { fitHelp, termWidth, didYouMean } from '../textfit';
import { setHumanSink } from '../envelope';
import { run as doctorCommand } from './doctor';
import { run as statusCommand } from './status';
import { run as providersCommand } from './providers';
import { run as releasesCommand } from './releases';
import { compareSemver, isSemver, precedenceVersion } from './update';
import { dueReleaseNotice } from '../releaseNotice';
import { loadKey, saveKey, normalizeKey, saveApiKey, loadConfig, saveConfig, configPaths } from '../config';
import { parseAgentRef, refMatchesSeal, type AgentRef } from '../ref';
import { MAX_SUBAGENT_MODELS, subagentSibling, applyAssignments, fillSubagentModels, assertModelFitsFramework, assertModelPresent, touchesModel, assertSubagentDefaultOffered, assertOthersFitFramework, assertVersionsFitFramework, frameworkNeedsToolModels, isHarnessFramework, renderListedVersions, renderSettings, renderVersionsLine, settingsArgs } from '../settings';
import { answerPending, cachedCredNames, CRED_KEYS, CRED_PRESETS, credOp, credOwnerOp, ensureModelKey } from '../credentials';
import { keepConnections, knocker, placesOf, warmer } from '../warm';
import { imagesReadTheSet, mayGoKeyless, pickModelKey, replKeyPrompt, resetModelKey } from '../modelkey';
import { SettingsConflictError, THINKING_LEVELS, type SettingsDoc, type ThinkingLevel } from '../../Settings';
import { splitHead, tokenize } from '../tokenize';
import { completePath, describeStaged, findDroppedFiles, prepareAttachments, stageDropped, stageFile, type Staged } from '../attach';
import { parseDownloadName, renderFiles, saveDownload, size } from '../download';
import { pandaLines, svgPixelLines } from '../logo';
import { stepsCommand, toolTarget } from '../steps';
import { thinkCommand } from '../think';
import { cachedUpstream, followMerge, mergeErrorLine, mergeInProgressOf, mergeStatusLines, mergeStepWord, rememberUpstream, upstreamNotice, upstreamStatusLine, type MergeFollowEnd } from '../merge';
import { mergeEnded, type MergeStatus } from '../../UpstreamMerge';
import { listInferenceProviders, type InferenceProvider, changesProvider } from '../../Providers';
import { MODEL_KEY_PREFIX } from '../../Credentials';
import { elapsedText, pickTurnWord, stepTokens, tokensText } from '../turnWords';
import { configuredInferenceKey, requireConfiguredInferenceKey, resetInferencePlan, applyResetInference, factsAsked, requiresProviderReset, deployWithInference } from '../inference';
import { burnAndRunway, canPayNow, ensureAccountPermission, parsePayArg, pickPayFrom, agentUrlOf, accountDaysToValidUntil, accountPriceLine, accountPhasePrice, accountAgentsPriceLine, usdPerHour, dollars, readWhoPays, within, type WhoPaysReads } from '../payFrom';
import { accountServiceOf, giveCard, signInGiver } from '../account/cards';
import type { AccountIo } from '../account/io';
import { accountBehind, OPENED, signsInToAccount } from '../account/setup';
import { addedMicros, topUp } from '../account/topup';
import { accountWaySteps } from '../account/wizard';
import type { AccountServiceWallet } from '../account/service';
import { allowanceOp, inSessionWords, storageOp, askStorageCardAtDeploy, cardBeforeStart, dataMovedOf, walletPaysSaves, whereDecides } from '../storage';
import { accountServiceFromEnv } from '../storage';
import { storageWarningWords, storageWatchWords } from '../storageWords';
import { momentWords } from '../moment';
import type { AgentStorageStatus } from '../../AgentStorage';
import { grantCoversAction } from '../../SandboxGrant';

// Tab-completion candidates for the active REPL level (canonical names only —
// aliases like link//unuse still work typed out but don't clutter the list).
export const L1_WORDS = ['list', 'use ', 'hello ', 'call ', 'rate ', 'deploy', 'start ', 'stop ', 'reset ', 'retry ', 'settings ', 'cred ', 'clone ', 'transfer ', 'authorizer ', 'grant ', 'revoke ', 'account', 'allowance ', 'storage ', 'balance', 'deposit', 'withdraw', 'ack', 'login', 'whoami', 'status ', 'doctor', 'providers', 'releases', 'help', 'quit'];
export const L2_WORDS = ['/hello', '/balance', '/allowance', '/storage', '/topup', '/start', '/stop', '/reset', '/settings', '/cred', '/think', '/clear', '/compact', '/restart', '/merge', '/sessions', '/activities', '/tasks', '/answer', '/proposals', '/result', '/steps', '/output', '/cancel', '/inbox', '/notices', '/schedules', '/attach', '/files', '/download', '/agentlog', '/startuplog', '/signatures', '/use', '/back', '/help', '/quit'];
let activeCompletions: string[] = L1_WORDS;
// First-argument completion per command (Tab after the command word).
// Static lists inline; AGENT resolves to the ids seen in the latest
// listing (banner / `list` / myRow refresh them as a side effect).
// This CLI process's identity for the agent's single-driver seat (WeChat
// semantics: entering a session claims the agent; a displaced window is told
// on its next message and re-enters to claim it back).
const clientInstanceId = (globalThis.crypto?.randomUUID?.() ?? `cli-${Date.now()}-${Math.floor(Math.random() * 1e9)}`);

/** The ONE money block both layers print (review: the two layers used to
 *  render different lines from different sources — same wallet, two answers).
 *  prepaid = the chain number; available = the provider's effective view and
 *  is ALWAYS shown ("couldn't check" ≠ "nothing owed"). */
type EffBalance = Awaited<ReturnType<AgenticID['getEffectiveBalance']>>;
function moneyBlock(prepaidWei: bigint | null, eff: EffBalance | null, effErr: string | null): void {
  say(`prepaid         ${prepaidWei == null ? '(unreadable)' : og(prepaidWei)}\n`);
  if (eff && eff.availableWei < eff.balanceWei) {
    if (eff.outstandingDebtWei > 0n) say(`  debt          ${og(eff.outstandingDebtWei)} (parked; settles from deposits first)\n`);
    if (eff.pendingSettlementWei > 0n) say(`  queued fees   ${og(eff.pendingSettlementWei)} (deducted over the next cycles)\n`);
    if (eff.reservedWei > 0n) say(`  reserved      ${og(eff.reservedWei)}\n`);
    say(`  available     ${og(eff.availableWei)} — what deploy and start can spend\n`);
  } else if (eff) {
    say(`  available     ${og(eff.availableWei)} (nothing owed or queued)\n`);
  } else {
    say(`  available     unknown (${effErr ? explainError(effErr).message : 'no answer'}) — the prepaid number may be optimistic\n`);
  }
}

/** Once-a-day update hint, driven by the attestor's /config (cli_latest +
 *  cli_notes — operator-set per release). Deliberately minimal: no npm,
 *  silent on any failure. It reads versions as `update` does (update.ts:
 *  strict semver, the running version without build metadata), so a value
 *  `update` would refuse ("v0.6.1") gives no hint; `update` installs
 *  cli_latest once it is on npm, so the hint names that command. Returns the
 *  lines to print and `shown()` to call once they are printed, so a hint
 *  that comes too late for the banner is neither printed nor counted. */
async function updateHint(attestorUrl?: string): Promise<{ lines: string[]; shown: () => void } | null> {
  if (!attestorUrl) return null;
  try {
    const cfg = (await (await fetch(`${attestorUrl}/config`, { signal: AbortSignal.timeout(4000) })).json()) as {
      cli_latest?: string; cli_notes?: string;
    };
    const latest = typeof cfg.cli_latest === 'string' ? cfg.cli_latest.trim() : '';
    if (!isSemver(latest)) return null;
    const mine = SDK_VERSION;
    const core = precedenceVersion(mine);
    if (!isSemver(core) || compareSemver(core, latest) >= 0) return null;
    // once per (day, latest)
    const stamp = join(configPaths().dir, 'update-hint.json');
    const today = new Date().toISOString().slice(0, 10);
    try {
      const prev = JSON.parse(readFileSync(stamp, 'utf8')) as { day?: string; latest?: string };
      if (prev.day === today && prev.latest === latest) return null;
    } catch { /* first time */ }
    const lines = [`update available: ${mine} → ${latest} — quit, then run: 0g-agentdna update`];
    if (cfg.cli_notes?.trim()) lines.push(cfg.cli_notes.trim());
    return {
      lines,
      // Create the config dir first: a user whose attestorUrl comes from
      // AGENTIC_* env has never hit a write path, so the dir may not exist —
      // without this the stamp write ENOENTs, the once-a-day guard never
      // records, and the hint nags every start (review #170). Don't swallow
      // silently either.
      shown: () => {
        try {
          mkdirSync(configPaths().dir, { recursive: true });
          writeFileSync(stamp, JSON.stringify({ day: today, latest }));
        } catch (e) { console.error(`(update-hint stamp unwritable: ${(e as Error).message} — the hint may repeat)`); }
      },
    };
  } catch {
    return null; // a down attestor never blocks or complains here
  }
}

/** -1/0/1 numeric dot-compare ("0.1.9" < "0.1.10"). Exported for tests —
 *  a wrong compare either nags forever or never hints. */
export function compareVersions(a: string, b: string): number {
  // parseInt tolerates suffixes ("7-rc1" → 7); anything unparsable is 0, so a
  // malformed advertised version can never mis-trigger the hint.
  const num = (x: string) => { const n = parseInt(x, 10); return Number.isFinite(n) ? n : 0; };
  const as = a.split('.').map(num), bs = b.split('.').map(num);
  for (let i = 0; i < Math.max(as.length, bs.length); i++) {
    const d = (as[i] ?? 0) - (bs[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** Short environment marker for prompts/errors: the attestor's hostname.
 *  Exported for tests. */
export function hostOf(url?: string): string {
  if (!url) return 'unset';
  try { return new URL(url).hostname; } catch { return url.slice(0, 24); }
}

/**
 * A failure meaning the SEAT was taken (occupancy.go): HTTP 409 with
 * 'displaced' or 'in use by another client' in the body. The seat gates the
 * chat turn and the seat-gated POSTs (cancelTask, /clear, /compact, the
 * interrupt brake) — all of them route through the displaced-seat prompt
 * instead of surfacing the raw error. The status-check GETs (task()) are
 * ungated today, so their routing is defensive: if the gate ever widens,
 * those paths still do the right thing. Exported for the tests: this is the
 * routing decision (which errors are seat events, not task errors).
 */
export function displacedFailure(failure: string): boolean {
  return /displaced|in use by another client/i.test(failure);
}

/**
 * The Esc brake's failure line — a PURE function on purpose. The brake fires
 * on an idle Esc, and at that moment the main loop is parked in its own
 * ask() prompt; calling ask() from here (via the seat handler) would queue a
 * second waiter, and ask hands lines out FIFO — the user's Enter would go to
 * the wrong prompt (a bare-Enter status refresh instead of a reclaim), and
 * their next chat message would be eaten as the prompt's non-empty answer.
 * So a displaced 409 prints a NOTICE that points at the paths which CAN
 * prompt (a chat turn, /cancel); every other failure keeps the old raw line.
 * Taking no ask and returning a string is the guarantee — pinned by a test
 * that drives the brake while a loop ask is pending.
 */
/**
 * The Esc brake: an idle Esc interrupts whatever the agent is still running
 * in the background. A top-level factory so the test can drive the REAL
 * handler (the 06d7a7d regression hid inside sessionRepl where no test could
 * reach it): `seat` is passed in and must NEVER be invoked — the brake fires
 * while the loop's ask() is pending, and any prompt from here is the FIFO
 * bug. `seatPromptPending` keeps the brake quiet while displacedSeat's own
 * prompt is on screen (firing then would print contradictory advice under a
 * prompt that is waiting for an answer).
 */
export function makeBrake(
  // A GETTER, not the client: s.client is replaced mid-session (/start,
  // /reset, the loop-top and bare-Enter reconnects, /stop) — capturing it
  // here would pin the brake to a stale (or stopped) container for the rest
  // of the session.
  getClient: () => { interrupt?: () => Promise<{ aborted: boolean; note?: string }> } | null | undefined,
  print: (line: string) => void,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- passed so the test can assert it is never used
  seat: (failure: string, reclaimedHint: string, leavesWhat?: string) => Promise<'reclaimed' | 'left' | null>,
  seatPromptPending: () => boolean,
): () => void {
  let last = 0;
  return () => {
    const now = Date.now();
    if (now - last < 2000) return;
    last = now;
    if (seatPromptPending()) return; // the seat prompt owns the screen — stay quiet
    const client = getClient();
    if (!client?.interrupt) { print('\n(this agent image has no interrupt endpoint — /reset is the only stop)\n'); return; }
    client.interrupt().then(
      (r) => print(r.aborted ? '\n⏹ stopped the running task\n' : `\n(nothing was running${r.note && !/nothing|no task|not running/i.test(r.note) ? ` — ${cleanCell(r.note)}` : ''})\n`),
      // NOT a prompt: the loop's ask() is pending right now — a notice only.
      // The seat argument is deliberately NOT called from here.
      (e) => print(brakeInterruptLine(e)),
    );
  };
}

export function brakeInterruptLine(e: unknown): string {
  const msg = (e as Error)?.message ?? '';
  if (displacedFailure(msg)) {
    // "/cancel" is NOT advised: an idle Esc usually means nothing is running,
    // and bare /cancel sends no POST then (no tasks / none in flight / status
    // GETs failing), so the seat prompt would never appear. "Send a message"
    // DOES work: the chat POST is seat-gated, gets the 409, and displacedSeat
    // reclaims and resends.
    return '\n⚠ this agent is now driven by another client — send a message to take the seat back\n';
  }
  return `\n(could not reach the agent to stop anything: ${cleanCell(plainError(e))})\n`;
}

/**
 * An error in the words a person reads: viem's first line (its short
 * message), an HTTP error's message without the request detail; no stack,
 * no raw call arguments. Exported for the tests.
 */
export function plainError(e: unknown): string {
  const err = e as { shortMessage?: string; message?: string };
  let msg = (err?.shortMessage ?? err?.message ?? String(e)).split('\n')[0].trim();
  // "<what>: HTTP 404: {"error":{"message":"unknown task"}}" → "unknown task (HTTP 404)"
  const http = /^(?:[\w.]+: )?HTTP (\d{3}):?\s*(.*)$/s.exec(msg);
  if (http) {
    let why = http[2].trim();
    try {
      const j = JSON.parse(why) as { error?: { message?: string } | string; message?: string };
      why = (typeof j.error === 'string' ? j.error : j.error?.message) ?? j.message ?? why;
    } catch { /* not JSON: as it is */ }
    msg = `${why || 'no reason given'} (HTTP ${http[1]})`;
  }
  return msg;
}

/**
 * The shared catch for a gated-POST failure: displaced → the seat handler
 * (which prompts and may reclaim); anything else → the caller's raw line.
 * `leavesWhat` for these paths is "leaves the seat with the other client" —
 * unlike the chat turn, declining does NOT close this window. Exported for
 * the tests: every task-path catch routes through here, so the routing
 * behavior is pinned in one place.
 */
export async function routeTaskFailure(
  print: (line: string) => void,
  seat: (failure: string, reclaimedHint: string, leavesWhat?: string) => Promise<'reclaimed' | 'left' | null>,
  e: unknown,
  rawLine: string,
  seatHint: string,
): Promise<'reclaimed' | 'left' | 'raw'> {
  const d = await seat((e as Error)?.message ?? '', seatHint, 'leaves the seat with the other client');
  if (d !== null) return d;
  if (rawLine) print(cleanStream(rawLine));
  return 'raw';
}

/**
 * The tasks bare `/cancel` stops: everything still in flight, NEWEST FIRST
 * (stopping only the newest would leave an older running turn alive;
 * 0g-harness and prime serialize turns, so a queued one is waiting on the
 * running one).
 * LEGACY(framework-migration): the prime mention.
 * Statuses arrive live from the agent; "unknown" (evicted or agent
 * restarted, 404) counts as not in flight — cancelling an unknown record
 * would claim to stop something nobody can see. Exported for the tests:
 * this is the re-attach story's decision core.
 */
export function inFlightIds(rows: Array<{ id: string; status: string }>): string[] {
  const out: string[] = [];
  for (let i = rows.length - 1; i >= 0; i--) {
    if (rows[i].status === 'queued' || rows[i].status === 'in_progress') out.push(rows[i].id);
  }
  return out;
}

/** A span of seconds, short: 12s, 4m, 3h, 2d. */
/** One line for a record of the agent's sign socket (`/signatures`). */
export function renderSignature(r: SignatureRecord): string {
  let what: string;
  if (r.kind === 'personal_sign') {
    what = r.text !== undefined ? `message ${JSON.stringify(r.text)}` : `message of ${r.length ?? '?'} bytes`;
  } else if (r.kind === 'typed_data') {
    const d = r.domain ?? {};
    what = `typed data ${r.primary_type ?? '?'}${d.name ? ` for ${d.name}` : ''}${d.verifying_contract ? ` at ${d.verifying_contract}` : ''}${d.chain_id ? ` on chain ${d.chain_id}` : ''}`;
  } else {
    const target = r.create ? 'a new contract' : r.to ?? '?';
    what = `transaction to ${target}${r.selector ? ` (${r.selector})` : ''} on chain ${r.chain_id ?? '?'}, value ${r.value ?? '0'} wei, nonce ${r.nonce ?? '?'}`;
  }
  const id = r.tx_hash ?? r.digest ?? r.msg_hash ?? '';
  return `#${r.seq} ${r.ts} ${r.result === 'refused' ? `REFUSED ${what}: ${r.reason ?? ''}` : `${what}${id ? ` ${id}` : ''}`}`;
}

function span(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

/** Who asked for an activity, as /activities shows it. */
const ASKED_BY: Record<string, string> = { user: 'you', job: 'job', schedule: 'reminder', plugin: 'plugin', agent: 'agent' };

/**
 * The /activities table over the agent's activity list: BY is who does the work
 * (the main agent or a subagent), FOR is who asked (you, a finished job, a
 * reminder, the agent itself). Ids print whole: they are what /result and
 * /cancel take. Exported for the tests.
 */
/**
 * Who asked for an activity, as /activities' FOR column says it. A command
 * or subagent: `you` when the turn that started it was the owner's
 * (`parent_trigger: user`, 0g-harness #12 on), `agent` otherwise. An older
 * harness names no parent turn; there one started while only the owner's
 * turns ran (by their start and end) counts as the owner's. Exported for the tests.
 */
export function askedFor(t: AgentActivityInfo, all: readonly AgentActivityInfo[], nowSec: number): string {
  if (t.type !== 'turn' && typeof t.parent_trigger === 'string') return t.parent_trigger === 'user' ? 'you' : 'agent';
  if (t.type !== 'turn' && t.trigger === 'agent') {
    const during = all.filter((x) => x.type === 'turn' && x.started_at !== undefined && x.started_at <= t.created_at && t.created_at <= (x.finished_at ?? nowSec));
    if (during.length && during.every((x) => x.trigger === 'user')) return 'you';
  }
  return ASKED_BY[t.trigger] ?? t.trigger;
}

/** Ids as a list shows them: a long one (a uuid in it) by its first 13
 *  characters (`resp_4702745b`, `bash-c917aa00`), longer where two would read
 *  the same; one of 20 characters or fewer (`task-weekly-report`) whole.
 *  /result, /cancel and /tasks take a unique start of an id. Exported for the tests. */
export function shortIds(ids: readonly string[]): string[] {
  return ids.map((id) => {
    if (id.length <= 20) return id;
    let n = Math.min(13, id.length);
    while (n < id.length && ids.some((o) => o !== id && o.startsWith(id.slice(0, n)))) n++;
    return id.slice(0, n);
  });
}

export function renderActivityTable(tasks: AgentActivityInfo[], nowMs: number, width = 1000): string[] {
  const ids = shortIds(tasks.map((t) => cleanCell(t.id)));
  const idw = Math.max(2, ...ids.map((id) => id.length)) + 2;
  // Narrow: AGE goes first, then FOR, then BY, before WHAT is squeezed.
  const show = { by: true, for: true, age: true };
  const room = (): number => width - 2 - idw - 13 - (show.by ? 10 : 0) - (show.for ? 10 : 0) - (show.age ? 6 : 0);
  for (const k of ['age', 'for', 'by'] as const) if (room() < 18) show[k] = false;
  const whatW = Math.max(10, Math.min(70, room()));
  const head = `  ${'ID'.padEnd(idw)}${'STATUS'.padEnd(13)}${show.by ? 'BY'.padEnd(10) : ''}${show.for ? 'FOR'.padEnd(10) : ''}${show.age ? 'AGE'.padEnd(6) : ''}WHAT`;
  return [
    head,
    ...tasks.map((t, i) =>
      `  ${ids[i].padEnd(idw)}${cellText(t.status, 13)}${show.by ? cellText(t.actor, 10) : ''}` +
      `${show.for ? cellText(askedFor(t, tasks, nowMs / 1000), 10) : ''}${show.age ? span(nowMs / 1000 - t.created_at).padEnd(6) : ''}` +
      `${fitRow(cleanCell(activityLabel(t.label)), whatW)}`),
  ];
}

export function renderProposalTable(list: SkillProposalSummary[], nowMs: number): string[] {
  const idw = Math.max(2, ...list.map((p) => cleanCell(p.id).length)) + 2;
  const stw = Math.max(5, ...list.map((p) => cleanCell(p.state).length + (p.auto ? 7 : 0))) + 2;
  const rows = list.map((p) => {
    const skills = p.skills.map((x) => `${x.change === 'added' ? '+' : x.change === 'removed' ? '-' : '~'}${cleanCell(x.name)}`).join(' ') || '—';
    const state = `${cleanCell(p.state)}${p.auto ? ' (auto)' : ''}`;
    return `  ${cleanCell(p.id).padEnd(idw)}${state.padEnd(stw)}${`${p.basis} jobs`.padEnd(9)}${agoText(p.created_at * 1000, nowMs).padEnd(10)}${skills}`;
  });
  return [`  ${'ID'.padEnd(idw)}${'STATE'.padEnd(stw)}${'BASIS'.padEnd(9)}${'AGE'.padEnd(10)}SKILLS`, ...rows];
}

export function renderProposal(p: SkillProposal): string[] {
  const out = [`proposal ${cleanCell(p.id)} — ${cleanCell(p.state)}${p.auto ? ' (applied without review)' : ''}${p.reason ? ` (${cleanCell(p.reason)})` : ''}`];
  if (p.effect) out.push('', ...p.effect.split('\n').map((l) => `  ${cleanCell(l)}`));
  out.push('', `skills: ${p.skills.map((x) => `${cleanCell(x.name)} ${x.change}${x.trial ? ` (plugin ${cleanCell(x.trial)})` : ''}`).join(', ') || 'none'}`);
  out.push(`basis: ${p.basis.length} hired job(s)`);
  for (const e of p.basis) out.push(`  - ${cleanCell(e.outcome ?? '?')}${e.rating !== undefined ? `, rating ${e.rating}` : ''}${e.lesson ? `: ${cleanCell(e.lesson)}` : ''}`);
  for (const n of p.notes) out.push(`note: ${cleanCell(n)}`);
  for (const n of p.problems) out.push(`check failed: ${cleanCell(n)}`);
  if (p.diff) out.push('', ...p.diff.replace(/\n$/, '').split('\n').map((l) => cleanCell(l)));
  const next = p.state === 'pending' ? `/proposals approve ${p.id} · reject ${p.id}` : p.state === 'applied' ? `/proposals revert ${p.id} puts it back` : '';
  if (next) out.push('', next);
  return out;
}

/** The /tasks list: id, state, open records, age, title. Exported for the tests. */
export function renderTaskTable(tasks: HarnessTask[], nowMs: number, width = 1000): string[] {
  // Ids as /activities shows them: short, a unique start (/tasks show takes it).
  const ids = shortIds(tasks.map((t) => cleanCell(t.id)));
  const idw = Math.max(2, ...ids.map((id) => id.length)) + 2;
  // Narrow: AGE goes first, then RUNS, then OPEN, before TITLE is squeezed.
  const show = { open: true, runs: true, age: true };
  const room = (): number => width - 2 - idw - 13 - (show.open ? 6 : 0) - (show.runs ? 6 : 0) - (show.age ? 6 : 0);
  for (const k of ['age', 'runs', 'open'] as const) if (room() < 18) show[k] = false;
  const titleW = Math.max(10, Math.min(60, room()));
  return [
    `  ${'ID'.padEnd(idw)}${'STATE'.padEnd(13)}${show.open ? 'OPEN'.padEnd(6) : ''}${show.runs ? 'RUNS'.padEnd(6) : ''}${show.age ? 'AGE'.padEnd(6) : ''}TITLE`,
    ...tasks.map((t, i) =>
      `  ${ids[i].padEnd(idw)}${cellText(t.state + (t.reason ? ` (${t.reason})` : ''), 13)}` +
      `${show.open ? String(t.records?.length ?? 0).padEnd(6) : ''}${show.runs ? String(t.runs?.count ?? 0).padEnd(6) : ''}` +
      `${show.age ? span(nowMs / 1000 - t.created_at).padEnd(6) : ''}${fitRow(cleanCell(t.title), titleW)}`),
  ];
}

const textArg = (v: unknown): string => (typeof v === 'string' ? v : '');
const listArg = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const objArg = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});

/**
 * One outcome record as the CLI shows it: a question with its options (the
 * recommended one starred), an action as steps, or a report. Every field is
 * the agent's text, cleaned for the terminal. Exported for the tests.
 */
export function renderTaskRecord(r: HarnessTaskRecord): string[] {
  const a = objArg(r.arguments);
  const kind = r.tool === 'raise_question' ? 'question' : r.tool === 'request_action' ? 'action' : r.tool === 'report_complete' ? 'report' : cleanCell(r.tool);
  const out = [`#${r.id} ${kind}${r.state === 'closed' ? ` (closed: ${cleanCell(r.closed?.how ?? '')})` : ''} · ${cleanCell(textArg(a.headline))}`];
  const block = (label: string, v: unknown): void => {
    const t = textArg(v).trim();
    if (t) out.push(`  ${label}:`, ...cleanStream(t).split('\n').map((l) => `    ${l}`));
  };
  if (r.tool === 'raise_question') {
    block('why', a.whyAsking);
    block('background', a.background);
    for (const q of listArg(a.questions).map(objArg)) {
      out.push(`  [${cleanCell(textArg(q.key))}] ${cleanCell(textArg(q.text))}${q.multiSelect ? ' (pick any)' : ''}`);
      for (const o of listArg(q.options).map(objArg)) {
        out.push(`    ${o.recommended ? '★' : '-'} ${cleanCell(textArg(o.key))}: ${cleanCell(textArg(o.label))} — ${cleanCell(textArg(o.consequence))}`);
        if (o.recommended && textArg(o.recommendationReason)) out.push(`      why: ${cleanCell(textArg(o.recommendationReason))}`);
      }
    }
  } else if (r.tool === 'request_action') {
    block('why', a.whyNeeded);
    for (const st of listArg(a.steps).map(objArg)) out.push(`  [${cleanCell(textArg(st.key))}] ${cleanCell(textArg(st.text))}`);
    block('the agent will check', a.verification);
    const hint = objArg(a.credential_hint);
    if (textArg(hint.title)) {
      out.push(`  credential needed: ${cleanCell(textArg(hint.title))} — ${cleanCell(textArg(hint.description))} (store it with /cred)`);
      if (textArg(hint.source)) out.push(`    the agent thinks it is at: ${cleanCell(textArg(hint.source))}`);
    }
  } else if (r.tool === 'report_complete') {
    block('summary', a.summary);
    block('how verified', a.howVerified);
    const notDone = listArg(a.notDone).map((x) => cleanCell(textArg(x))).filter(Boolean);
    out.push(notDone.length ? '  not done:' : '  not done: nothing', ...notDone.map((x) => `    - ${x}`));
    const verify = listArg(a.verify).map((x) => cleanCell(textArg(x))).filter(Boolean);
    if (verify.length) out.push('  check:', ...verify.map((x) => `    - ${x}`));
    const files = Array.isArray(r.files) ? r.files : [];
    if (files.length) out.push(`  files in the outbox: ${files.map((f) => `${cleanCell(f.name)} (${Math.max(1, Math.round(f.bytes / 1024))} KB)`).join(', ')} — /files saves them`);
  }
  return out;
}

export const planEnded = (state: string): boolean => state === 'done' || state === 'failed' || state === 'archived';

export function planLines(plan: HarnessTaskPlan | undefined, max = 5, now?: number): string[] {
  const e = plan?.entries ?? [];
  if (!e.length) return [];
  const done = e.filter((x) => x.status === 'completed').length;
  const cur = e.findIndex((x) => x.status === 'in_progress');
  const from = Math.max(0, Math.min(cur >= 0 ? cur - 1 : e.findIndex((x) => x.status !== 'completed'), e.length - max));
  const mark = (st: string): string => (st === 'completed' ? '☑' : st === 'in_progress' ? '▶' : '☐');
  const shown = e.slice(Math.max(0, from), Math.max(0, from) + max).map((x) => `  ${mark(x.status)} ${cleanCell(x.content)}`);
  const age = now !== undefined && plan?.updated_at ? ` · updated ${agoText(plan.updated_at * 1000, now)}` : '';
  return [`plan · ${done} of ${e.length} done${age}`, ...shown];
}

/** /tasks show: the task's state, its last run and its records. `compact`: what waits on the owner as the answer box shows it (the task view). Exported for the tests. */
export function renderTask(t: HarnessTask, o: { compact?: boolean } = {}): string[] {
  const last = t.runs?.last;
  const lines = [
    `${cleanCell(t.id)} — ${cleanCell(t.state)}${t.reason ? ` (${cleanCell(t.reason)})` : ''} · ${cleanCell(t.title)}`,
    `  runs ${t.runs?.count ?? 0}${t.pending ? ` · ${t.pending} input(s) waiting` : ''}`,
  ];
  if (last?.error) lines.push(`  last run: ${cleanCell(last.error)}`);
  lines.push(...planLines(t.plan, o.compact ? 5 : 30, Date.now()).map((l) => `  ${l}`));
  const shown = new Set<number>();
  for (const r of [...(t.records ?? []), ...(t.outcome ?? [])]) {
    if (shown.has(r.id)) continue;
    shown.add(r.id);
    lines.push(...(o.compact && waitsOnOwner(r) ? renderQuestion(r) : renderTaskRecord(r)));
  }
  if (!shown.size) lines.push(t.state === 'working' || t.state === 'queued' ? '  (no record yet)' : '  (no record)');
  return lines;
}

export interface AnswerQuestion { key: string; text: string; multi: boolean; options: Array<{ key: string; label: string; recommended: boolean }> }

export function recordQuestions(r: HarnessTaskRecord): AnswerQuestion[] {
  const a = objArg(r.arguments);
  if (r.tool === 'request_action') {
    const steps = listArg(a.steps).map(objArg).map((st) => cleanCell(textArg(st.text))).filter(Boolean);
    return [{ key: 'action', text: steps.length ? steps.join(' · ') : cleanCell(textArg(a.headline)), multi: false, options: [{ key: 'done', label: 'I did it', recommended: false }] }];
  }
  const out: AnswerQuestion[] = [];
  listArg(a.questions).map(objArg).forEach((q, n) => {
    const options = listArg(q.options).map(objArg).map((o) => ({ key: cleanCell(textArg(o.key)), label: cleanCell(textArg(o.label)) || cleanCell(textArg(o.key)), recommended: o.recommended === true })).filter((o) => o.key);
    out.push({ key: cleanCell(textArg(q.key)) || `q${n + 1}`, text: cleanCell(textArg(q.text)), multi: q.multiSelect === true, options });
  });
  if (!out.length) out.push({ key: 'answer', text: cleanCell(textArg(a.headline)), multi: false, options: [] });
  return out;
}

export function renderQuestion(r: HarnessTaskRecord): string[] {
  const head = cleanCell(textArg(objArg(r.arguments).headline));
  const lines = [`◆ #${r.id} ${r.tool === 'request_action' ? 'needs you to act' : 'asks you'}${head ? `: ${head}` : ''}`];
  const qs = recordQuestions(r);
  for (const q of qs) {
    if (q.text && (qs.length > 1 || q.text !== head)) lines.push(`  ${q.text}${q.multi ? ' (pick any)' : ''}`);
    const w = Math.max(6, ...q.options.map((o) => o.key.length));
    q.options.forEach((o, i) => lines.push(`    ${i + 1}. ${o.key.padEnd(w)}  ${o.label}${o.recommended ? '  (recommended)' : ''}`));
    lines.push(`    ${' '.repeat(String(q.options.length + 1).length + 1)} ${'other…'.padEnd(w)}  your own words`);
  }
  return lines;
}

export type AnswerPick = { key: string; option?: string; text?: string };

export function answerText(r: HarnessTaskRecord, picks: readonly AnswerPick[]): string {
  const head = cleanCell(textArg(objArg(r.arguments).headline));
  const qs = recordQuestions(r);
  const line = (p: AnswerPick): string => {
    const q = qs.find((x) => x.key === p.key);
    const opts = (p.option ?? '').split(',').map((k) => k.trim()).filter(Boolean).map((k) => {
      const o = q?.options.find((x) => x.key === k);
      return o && o.label !== o.key ? `${k} (${o.label})` : k;
    });
    const said = [opts.join(', '), p.text?.trim() ?? ''].filter(Boolean).join(' — ');
    return qs.length > 1 || r.tool !== 'request_action' ? `- ${p.key}: ${said}` : said;
  };
  return [`Answer to #${r.id}${head ? ` (${head})` : ''}:`, ...picks.map(line)].join('\n');
}

export function parsePick(q: AnswerQuestion, typed: string): AnswerPick | null {
  const t = typed.trim();
  if (!t) return null;
  if (q.multi) {
    const parts = t.split(/[\s,]+/).filter(Boolean);
    const keys = parts.map((p) => (/^\d+$/.test(p) ? q.options[Number(p) - 1]?.key : q.options.find((o) => o.key === p)?.key));
    if (keys.length && keys.every(Boolean)) return { key: q.key, option: keys.join(',') };
    return { key: q.key, text: t };
  }
  const n = /^\d+$/.test(t) ? Number(t) : NaN;
  const byNumber = Number.isFinite(n) ? q.options[n - 1] : undefined;
  const byKey = q.options.find((o) => o.key === t);
  const o = byNumber ?? byKey;
  return o ? { key: q.key, option: o.key } : { key: q.key, text: t };
}

/**
 * One inbox message as the session prints it: why the agent spoke up, then
 * what it said. Exported for the tests.
 */
/** A notice's text in plain words: a subagent's end (its id short, for /result). */
/** An activity's label in plain words: a subagent's wake-up turn as `subagent finished (a3d11469)`. */
function activityLabel(label: string): string {
  const m = /^Background subagent ([0-9a-f][0-9a-f-]{7,}) finished\b/.exec(label);
  return m ? `subagent finished (${m[1].slice(0, 8)})` : label;
}

function plainNotice(text: string): string {
  return text.replace(/Background subagent ([0-9a-f][0-9a-f-]{7,}) finished and will do no further work unless you send it more\.?/g,
    (_m, id: string) => `a subagent finished — /result ${id.slice(0, 8)}`);
}

export function renderInboxMessage(m: AgentInboxMessage): string {
  const label = cleanCell(plainNotice(m.label ?? ''));
  const why = m.trigger === 'job' ? `job finished · ${label}`
    : m.trigger === 'schedule' ? `reminder · ${label}`
    : label || cleanCell(m.trigger);
  const lines = [`◆ agent · ${why}`];
  if (m.text?.trim()) lines.push(cleanStream(plainNotice(m.text)).replace(/\s+$/, ''));
  if (m.status === 'failed') lines.push(`(that turn failed: ${cleanCell(m.error ?? 'no reason given')})`);
  else if (m.status === 'cancelled') lines.push('(that turn was cancelled)');
  return `${lines.join('\n')}\n`;
}

/** The /schedules lines: id, how often, when next, the reminder's text.
 *  Exported for the tests. */
/** "just now", "5 min ago", "3 h ago", "2 d ago": how long since `atMs`. */
export function agoText(atMs: number, nowMs: number): string {
  const s = Math.max(0, Math.round((nowMs - atMs) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86_400)} d ago`;
}

/**
 * What Tab offers after `/sessions`: its subcommands, and `switch <short id>`
 * and `switch <title>` for each session in `list` (as {@link orderSessions}
 * orders them).
 */
export function sessionCompletions(list: readonly AgentSession[], rest = '', shown?: readonly ShownSession[] | null): string[] {
  if (!rest.startsWith('switch ')) return ['list', 'new ', 'fork ', 'main', 'switch '];
  // After `switch `: the sessions, numbered as the list the owner last saw.
  return (shown ?? shownSessions(list)).map((x, i) => `switch ${i + 1} ${x.title}`);
}

/** One row of a `/sessions` listing as shown: its id, and its title as the list prints it. */
export interface ShownSession { id: string; title: string }

/** A session's title as the list prints it, on one line. */
function sessionTitle(x: AgentSession): string {
  // The default session is `main` here, whatever the harness calls it.
  const title = x.id === 'owner-chat' ? 'main conversation' : x.title?.trim() ? cleanCell(x.title).replace(/\s+/g, ' ') : '(untitled)';
  return x.kind === 'task' ? `[task] ${title}` : title;
}

/** The listing's rows in the order `/sessions` numbers them. */
export function shownSessions(list: readonly AgentSession[]): ShownSession[] {
  return orderSessions(list).map((x) => ({ id: x.id, title: sessionTitle(x) }));
}

/** Sessions as `/sessions` numbers them: the most recently active first. */
export function orderSessions(list: readonly AgentSession[]): AgentSession[] {
  return [...list].sort((a, b) => (b.updated_at ?? 0) - (a.updated_at ?? 0));
}

/** The owner's default session as the shell names it: `owner-chat` on the wire, `main` on screen. */
export const MAIN_SESSION = 'main';

/** A session's id as the list shows it: owner-chat as `main`, others their first 13 characters (`sess-5d25f787`). */
export function shortSessionId(id: string): string {
  return id === 'owner-chat' ? MAIN_SESSION : id.slice(0, 13);
}

/**
 * The `/sessions` listing: a number to switch by, the short id, its state,
 * when it was last active, and its title (the harness names a session after
 * its first message), `*` on the one chat goes to.
 */
export function renderSessionList(list: readonly AgentSession[], current: string, nowMs: number, width = Infinity): string[] {
  const rows = orderSessions(list);
  const lines = [`    #  ${'SESSION'.padEnd(15)}${'STATE'.padEnd(9)}${'ACTIVE'.padEnd(13)}TITLE`];
  rows.forEach((x, i) => {
    // updated_at is in seconds on the wire; accept milliseconds too.
    const at = x.updated_at > 1e12 ? x.updated_at : x.updated_at * 1000;
    const head = `  ${x.id === current ? '*' : ' '} ${String(i + 1).padStart(2)}  ${cleanCell(shortSessionId(x.id)).padEnd(15)}${cleanCell(x.state).padEnd(9)}${(x.updated_at ? agoText(at, nowMs) : '-').padEnd(13)}`;
    // A long title goes on under the TITLE column.
    const title = Number.isFinite(width) && width - head.length >= 12 ? wrapProse(sessionTitle(x), width - head.length) : [sessionTitle(x)];
    title.forEach((t, j) => lines.push(`${j ? ' '.repeat(head.length) : head}${t}`));
  });
  return lines;
}

/** The most messages of a session's conversation the shell reads back. */
export const CONVERSATION_MAX = 2000;
/** Messages per request while reading one back (the harness's most), and the most text of each. */
const CONVERSATION_PAGE = 200;
const CONVERSATION_TEXT = 65536;

/**
 * A session's conversation, oldest first, read back page by page from the
 * newest (at most `max` messages; `capped`: older ones were left). null when
 * the agent's runtime cannot read one back (an older 0g-harness or sealed).
 * Exported for the tests.
 */
export async function readConversation(
  c: Pick<AgentClient, 'sessionMessages'>, id: string, max = CONVERSATION_MAX,
): Promise<{ data: AgentSessionMessage[]; capped: boolean } | null> {
  let data: AgentSessionMessage[] = [];
  let before: number | undefined;
  let capped = false;
  for (;;) {
    const page = await c.sessionMessages!(id, { limit: CONVERSATION_PAGE, ...(before !== undefined ? { before } : {}), maxChars: CONVERSATION_TEXT, tools: true });
    if (!page) {
      if (before === undefined) return null;
      break;
    }
    data = [...page.data, ...data];
    if (!page.has_more || !page.data.length) break;
    if (data.length >= max) { capped = true; break; }
    before = page.data[0].seq;
  }
  if (data.length > max) { data = data.slice(-max); capped = true; }
  return { data, capped };
}

const CONVERSATION_RECENT = 40;
const keptConversations = new Map<string, { data: AgentSessionMessage[]; capped: boolean }>();

export function forgetConversation(key: string): void { keptConversations.delete(key); }

export function forgetAgentConversations(agentId: string): void {
  for (const k of [...keptConversations.keys()]) if (k.startsWith(`${agentId}:`)) keptConversations.delete(k);
}

export async function readConversationKept(
  c: Pick<AgentClient, 'sessionMessages'>, key: string, id: string,
): Promise<{ data: AgentSessionMessage[]; capped: boolean } | null> {
  const old = keptConversations.get(key);
  if (old?.data.length) {
    const page = await c.sessionMessages!(id, { limit: CONVERSATION_RECENT, maxChars: CONVERSATION_TEXT, tools: true });
    if (page && !page.has_more) {
      const conv = { data: page.data, capped: false };
      keptConversations.set(key, conv);
      return conv;
    }
    const head = page?.data[0];
    const at = head ? old.data.findIndex((m) => m.seq === head.seq && m.role === head.role) : -1;
    if (page && head && at >= 0) {
      let data = [...old.data.slice(0, at), ...page.data];
      let capped = old.capped;
      if (data.length > CONVERSATION_MAX) { data = data.slice(-CONVERSATION_MAX); capped = true; }
      const conv = { data, capped };
      keptConversations.set(key, conv);
      return conv;
    }
  }
  const conv = await readConversation(c, id);
  if (conv) keptConversations.set(key, conv);
  return conv;
}

/** One part of a conversation as the shell prints it (showConversation): a tool call carries `call`. */
export type ConversationRow = { kind: 'rule' | 'note' | 'owner' | 'answer' | 'tool' | 'failed'; text: string; call?: ToolCallView };

/**
 * A session's conversation as the shell prints it on a new screen: a rule
 * naming the session, how many messages and when the last was, then every
 * message whole (owner rows: a message, its lines unwrapped; answer rows:
 * the agent's text, Markdown as written) and each tool call where it was
 * made. `failed`: the session's failed turns (their activity records: when
 * each started, its error), each said where it ended, after the owner's
 * message it did not answer (within 5 s of it, the turn left without text).
 * `conv` null: the rule alone. The text is the agent's: cleaned here.
 * Exported for the tests.
 */
export function conversationRows(conv: { data: readonly AgentSessionMessage[]; capped: boolean } | null, o: { title: string; width: number; nowMs: number; failed?: ReadonlyArray<{ at: number; error: string }> }): ConversationRow[] {
  const w = Number.isFinite(o.width) ? Math.max(30, Math.min(o.width, 110)) : Infinity;
  const rule = (label: string): string => { const t = `── ${label} `; return Number.isFinite(w) ? t + '─'.repeat(Math.max(3, w - textCols(t))) : `${t}──`; };
  if (!conv) return [{ kind: 'rule', text: rule(o.title) }];
  // The messages counted: what the owner wrote and the agent answered, not its tool calls.
  const said = conv.data.filter((m) => m.role !== 'tool');
  const n = said.length;
  if (!n) return [{ kind: 'rule', text: rule(`${o.title} · nothing said yet`) }];
  const last = said[n - 1];
  const when = last.at ? ` · last ${agoText(last.at * 1000, o.nowMs)}` : '';
  const rows: ConversationRow[] = [{ kind: 'rule', text: rule(`${o.title} · ${n}${conv.capped ? '+' : ''} message${n === 1 ? '' : 's'}${when}`) }];
  if (conv.capped) rows.push({ kind: 'note', text: `(earlier messages not shown: only the last ${n})` });
  // The owner's messages a failed turn left unanswered, and that turn's error.
  const failedFor = new Map<number, string>();
  if (o.failed?.length) {
    const answered = new Set(conv.data.filter((m) => m.role === 'assistant' && m.turn !== undefined).map((m) => m.turn));
    const used = new Set<number>();
    for (const m of conv.data) {
      if (m.role !== 'user' || !m.at || (m.turn !== undefined && answered.has(m.turn))) continue;
      const k = o.failed.findIndex((f, i) => !used.has(i) && Math.abs(f.at - m.at!) <= 5);
      if (k >= 0) { used.add(k); failedFor.set(m.seq, o.failed[k].error); }
    }
  }
  let failing: string | null = null;
  const endTurn = (): void => { if (failing !== null) rows.push({ kind: 'failed', text: failureText(failing) }); failing = null; };
  for (const m of conv.data) {
    if (m.role === 'user') endTurn();
    if (m.role === 'tool') {
      rows.push({ kind: 'tool', text: '', call: { tool: m.tool, args: m.arguments?.text, result: m.result ?? null } });
      continue;
    }
    const lines = cleanStream(m.text).split('\n');
    while (lines.length > 1 && !lines[lines.length - 1].trim()) lines.pop();
    if (m.truncated) lines.push(`… (${m.chars} characters in all)`);
    if (m.role === 'user') {
      if (m.images) lines[lines.length - 1] += `${lines[lines.length - 1] ? ' ' : ''}[${m.images === 1 ? 'an image' : `${m.images} images`}]`;
      rows.push({ kind: 'owner', text: lines.join('\n') });
      failing = failedFor.get(m.seq) ?? null;
    } else {
      rows.push({ kind: 'answer', text: lines.join('\n') });
    }
  }
  endTurn();
  return rows;
}

/** A failed turn read back: the red mark, what failed, wrapped under it. Exported for the tests. */
export function failedRows(text: string, paint: { width: number; colors: boolean }): string[] {
  const red = (t: string): string => (paint.colors ? `\u001b[31m${t}\u001b[0m` : t);
  return wrapProse(cleanCell(text), Math.max(10, paint.width - 2)).map((l, i) => `${i ? '  ' : `${red('⏺')} `}${red(l)}`);
}

/** The agentSeal wallet below this is low: the agent's commits may fail. */
const LOW_GAS_WEI = parseEther('0.005');

/** What the agent's card shows besides the phase: read on entering the agent and every minute after (readCard). */
export interface AgentCardData {
  name?: string | null;
  /** The agentSeal wallet's balance: the gas of the agent's commits. */
  gasWei?: bigint | null;
  /** False when a card pays for what the agent saves (storage.ts walletPaysSaves). */
  walletPaysSaves?: boolean;
  /** The owner's prepaid sandbox balance, what of it can still be spent (less what is owed or queued), and how long that lasts. */
  prepaidWei?: bigint | null;
  availableWei?: bigint | null;
  runwayMin?: number | null;
  /** The container's last warning report, and when it was made. */
  warning?: string | null;
  warningAt?: string;
  /** How the storage card stands, as the listing row carries it (null: not read). */
  storage?: { state: string; endsAt: number | null } | null;
  lastRefused?: import('../../AgenticID').LastRefused | null;
  hourlyMicros?: number | null;
  stoppedHourlyMicros?: number | null;
  payer?: string | null;
}

/** An amount of OG as short as the card shows it: `0 OG`, `0.042 OG`, `18.6 OG`. Exported for the tests. */
export function cardOg(wei: bigint): string {
  if (wei === 0n) return '0 OG';
  const v = Number(wei) / 1e18;
  if (v < 0.001) return '<0.001 OG';
  const t = v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v >= 1 ? v.toFixed(2) : v.toFixed(3);
  return `${t.includes('.') ? t.replace(/\.?0+$/, '') : t} OG`;
}

/** Minutes of runway in a word: `45 min`, `77 h`, `12 d`. Exported for the tests. */
export function runwayText(min: number): string {
  if (min < 60) return `${Math.max(0, Math.round(min))} min`;
  if (min < 48 * 60) return `${Math.round(min / 60)} h`;
  return `${Math.round(min / 1440)} d`;
}

/**
 * The agent's card (inkView.ts InkCard): who it is, its status, its money,
 * and what needs the owner: the attestor out of reach, the container's last
 * error or warning, a wallet too low for its commits (one line with a
 * warning about that wallet). Exported for the tests.
 */
export function commitAlert(warning: string, topped: boolean, card = false): string | null {
  const m = /^agent data not committed to chain(?: \((\d+) attempts\))?: ([\s\S]*)$/.exec(warning.trim());
  if (!m) return null;
  if (topped) return 'changes not saved on chain yet: topped up since — they go on chain at its next try';
  const w = /wallet \S+ has (\S+) OG, about (\S+) OG is needed/.exec(m[2]);
  if (w && card) return `changes not saved on chain: the agent wallet has ${w[1]} OG, its next commit needs about ${w[2]} OG — /stop, then /start: from then on its allowance pays`;
  if (w) return `changes not saved on chain: the agent wallet has ${w[1]} OG, its next commit needs about ${w[2]} OG — /topup (it commits again by itself)`;
  return `changes not saved on chain${m[1] ? ` (${m[1]} tries)` : ''}: ${m[2]} — it keeps trying`;
}

export const shortAddress = (a: string): string => (a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

/** The wallet line of an agent's own balance: what it pays on its own. A
 *  card in force, its saves need none of it; on the old storage its wallet
 *  pays only the uploads to 0G Storage (since 0.7.0 AgentDNA pays its
 *  commits to chain). Exported for the tests. */
export function walletPaysLine(walletPaysSaves: boolean | undefined): string {
  return walletPaysSaves === false
    ? 'agent — its own wallet; from its first start with an allowance, its saves need none of it: the allowance pays the storage, AgentDNA the chain\n'
    : 'agent — its own wallet, pays only the uploads to 0G Storage\n';
}

export function agentCardView(c: { agentId: string; phase: string; failure?: string; stale?: boolean; card?: AgentCardData; now?: number; operator?: string | null; payFrom?: '0g-account' | 'deposit' | null }): InkCard {
  const d = c.card ?? {};
  const running = c.phase === 'running';
  const account = !c.operator && c.payFrom === '0g-account';
  const money = [
    d.gasWei != null ? `agent wallet ${cardOg(d.gasWei)}` : '',
    c.operator
      ? `sandbox paid by operator ${shortAddress(c.operator)}`
      : account
        ? (accountPhasePrice(c.phase, d.hourlyMicros, d.stoppedHourlyMicros, d.payer) ?? 'sandbox paid from the 0G account')
        : d.prepaidWei != null ? `prepaid ${cardOg(d.prepaidWei)}${d.availableWei != null && d.availableWei < d.prepaidWei ? ` (available ${cardOg(d.availableWei)})` : ''}${d.runwayMin != null ? ` ≈ ${runwayText(d.runwayMin)}` : ''}` : '',
  ].filter(Boolean).join(' · ');
  const alerts: string[] = [];
  if (d.lastRefused) alerts.push(`the last ${d.lastRefused.request} was refused: ${d.lastRefused.reason}`);
  if (!c.operator && !account && d.availableWei != null && d.availableWei < SPENDABLE_MIN_WEI) alerts.push(spentAlert(d.prepaidWei ?? undefined, d.availableWei));
  if (c.stale) alerts.push('attestor unreachable');
  if (!running && c.failure && c.phase !== 'failed') alerts.push(`last error: ${c.failure}`);
  const cardPays = d.walletPaysSaves === false;
  const low = !cardPays && d.gasWei != null && d.gasWei < LOW_GAS_WEI;
  const lowLine = 'agent wallet low — its uploads to 0G Storage may fail; /topup';
  if (d.warning) {
    // The container's last report can be older than the balance read: a
    // wallet topped up since clears it at the agent's next commit.
    const had = /(\d+(?:\.\d+)?) OG/.exec(d.warning)?.[1];
    const topped = !!had && d.gasWei != null && Number(d.gasWei) / 1e18 > Number(had) + 1e-9;
    const aboutWallet = /wallet/i.test(d.warning);
    // The way out first: a long report is cut at the card's edge.
    alerts.push(commitAlert(d.warning, topped, cardPays) ?? (topped ? `topped up since; clears at its next commit · ${d.warning}` : low && aboutWallet ? `agent wallet ${cardOg(d.gasWei!)} — /topup · ${d.warning}` : d.warning));
    if (low && !aboutWallet) alerts.push(lowLine);
  } else if (low) {
    alerts.push(lowLine);
  }
  // Running, but its container has not reported past its heartbeat: said before the attestor calls it stopped.
  const quiet = quietMinutes(c.phase, d.warningAt, c.now);
  return {
    title: d.name ? `${d.name} · agent ${c.agentId}` : `agent ${c.agentId}`,
    status: quiet !== null ? `running · no report for ${quiet} min` : running ? 'running' : phaseNote(c.phase, c.failure) || c.phase,
    tone: quiet !== null ? 'warn' : running ? 'ok' : c.phase === 'deploying' ? 'warn' : c.phase === 'stopped' ? 'idle' : 'bad',
    money: money || 'balances not read yet',
    alerts,
  };
}

/**
 * The session `/sessions switch <arg>` means: a number counts in the list
 * the owner last saw (`shown`; the title Tab adds after it is ignored),
 * else an id, id prefix or words of a title. `number` without `shown`: no
 * list was shown yet; `gone`: the one shown under that number is no more.
 */
export function pickSession(list: readonly AgentSession[], arg: string, shown?: readonly ShownSession[] | null, quoted = false): { hit?: AgentSession; number?: number; gone?: ShownSession } {
  const rows = orderSessions(list);
  const title = arg.toLowerCase();
  const num = quoted ? null : /^(\d+)(?:\s+(.*))?$/.exec(arg);
  // A bare number or its actual Tab completion refers to the displayed row.
  // The first word of an ordinary title is allowed to be a number.
  if (num && (!num[2] || shown?.[Number(num[1]) - 1]?.title === num[2])) {
    const number = Number(num[1]);
    if (!shown) return { number };
    const row = shown[number - 1];
    if (!row) return { number };
    const hit = list.find((x) => x.id === row.id);
    return hit ? { hit, number } : { number, gone: row };
  }
  const exact = rows.find((x) => x.title?.toLowerCase() === title);
  const byId = rows.find((x) => x.id === arg) ?? rows.find((x) => x.id.startsWith(arg));
  const hit = (quoted ? exact ?? byId : byId ?? exact) ?? rows.find((x) => (x.title || '').toLowerCase().includes(title));
  return hit ? { hit } : {};
}

/** Describe simple schedules, keeping the full rule for calendar expressions. */
function scheduleFrequency(r: AgentSchedule): string {
  if (r.kind === 'at' || r.kind === 'after') return 'once';
  if (r.kind === 'every') return r.everySeconds ? `every ${span(r.everySeconds)}` : 'recurring';
  const lines = (r.rrule ?? '').trim().split(/\r?\n/).filter(Boolean);
  const rules = lines.filter((line) => !/^DTSTART[;:]/i.test(line));
  // Preserve BYDAY, time zones and other calendar constraints verbatim.
  const raw = lines.map((line) => cleanCell(line)).join(' · ') || 'rule unavailable';
  if (rules.length !== 1 || !/^RRULE:/i.test(rules[0]) || lines.some((line) => /^DTSTART;/i.test(line))) return raw;
  const parts = rules[0].slice(6).toUpperCase().split(';');
  if (!parts.every((s) => /^(FREQ=[A-Z]+|(INTERVAL|COUNT)=[1-9]\d*)$/.test(s))) return raw;
  const fields = new Map(parts.map((s) => s.split('=') as [string, string]));
  const units: Record<string, string> = { SECONDLY: 'second', MINUTELY: 'minute', HOURLY: 'hour', DAILY: 'day', WEEKLY: 'week', MONTHLY: 'month', YEARLY: 'year' };
  const unit = units[fields.get('FREQ') ?? ''];
  if (!unit || fields.size !== parts.length) return raw;
  const count = fields.get('COUNT');
  if (count === '1') return 'once';
  const interval = fields.get('INTERVAL') ?? '1';
  const how = interval === '1' ? `every ${unit}` : `every ${interval} ${unit}s`;
  return count ? `${how} (${count} times)` : how;
}

export function renderSchedules(list: AgentSchedule[], nowMs: number): string[] {
  const idw = Math.max(2, ...list.map((r) => cleanCell(r.id).length)) + 2;
  return list.map((r) => {
    const how = scheduleFrequency(r);
    const at = Date.parse(r.scheduledAt);
    const due = r.state === 'overdue' || at <= nowMs ? 'due now' : Number.isFinite(at) ? `in ${span((at - nowMs) / 1000)}` : 'time unknown';
    return `  ${cleanCell(r.id).padEnd(idw)}${how.padEnd(11)} ${due.padEnd(12)}${cleanCell(r.prompt)}`;
  });
}

// A task's questions and run ends, and hand-offs from any turn (taskNotices.ts).
export { renderRecordNotice, renderTaskNotice } from '../taskNotices';

/** What /inbox (or /notices) says when there is nothing to show; all: `/inbox all`. */
export function noNoticesText(all: boolean): string {
  return all ? 'no notices from the agent yet\n' : 'no unread notices from the agent (/inbox all lists the ones you\'ve seen)\n';
}

/** /files' heading for a listing (empty: what it says instead). */
export function filesText(dir: 'outbox' | 'inbox', empty: boolean, savedTo?: string, saved: readonly string[] = []): string {
  if (dir === 'outbox') {
    if (!empty) return 'files the agent left for you (~/outbox):\n';
    if (savedTo && saved.length) {
      return `nothing waiting on the agent — ${saved.length === 1 ? '1 file' : `${saved.length} files`} saved to ${savedTo} this session (latest: ${saved[saved.length - 1]})\n`;
    }
    return savedTo ? `nothing from the agent yet — files it makes for you are saved to ${savedTo}\n` : 'nothing from the agent yet — /download <name> saves one it leaves for you\n';
  }
  return empty ? 'you have sent no files (~/inbox) — /attach sends one with your next message\n' : 'files you sent (~/inbox):\n';
}

/** What stopping an activity did, in words. */
const STOP_OUTCOME: Record<AgentActivityStop['outcome'], string> = {
  cancelled: 'stopped',
  'already-finished': 'already finished',
  'not-running': 'not running',
};

/**
 * Follows one agent's notices (its inbox) for a session: first the messages
 * that came in while nobody was looking, then each new one as the agent's
 * live feed announces it. `show` prints a rendered message, now or at the
 * next prompt, and calls `shown` once it is on screen (`count`: how many
 * notices the text holds); the message is acked then, so
 * another window does not show it again. A message is shown once per feed.
 * `follow` is called with the session's current client before every prompt
 * and restarts the feed when the client changed (/start, /reset); an agent
 * without an inbox gets no feed. `work` takes the same feed for the agent's
 * background work: task questions and run ends, hand-offs from any turn
 * (taskNotices.ts). Exported for the tests.
 */
export function makeInboxFeed(show: (text: string, shown: () => void, count: number) => void, work?: ReturnType<typeof makeWorkWatch>): {
  follow(client: AgentClient | undefined): void;
  stop(): void;
} {
  let current: AgentClient | undefined;
  let ac: AbortController | null = null;

  async function run(client: AgentClient, signal: AbortSignal): Promise<void> {
    const watch = work?.attach(client, signal);
    const seen = new Set<number>();
    let acked = 0;
    const present = (msgs: AgentInboxMessage[], away: boolean): void => {
      const fresh = msgs.filter((m) => !seen.has(m.seq));
      if (!fresh.length || signal.aborted) return;
      for (const m of fresh) seen.add(m.seq);
      const through = Math.max(...fresh.map((m) => m.seq));
      const text = (away ? `\nnotices while you were away (${fresh.length}):\n` : '\n') + fresh.map(renderInboxMessage).join('\n');
      show(text, () => {
        if (through <= acked) return;
        acked = through;
        // Best-effort: a window that lost the seat cannot ack (409), and the
        // owner's next window shows the message again.
        client.ackInbox?.(through).catch(() => undefined);
      }, fresh.length);
    };
    const readUnread = async (away: boolean): Promise<number | undefined> => {
      const page = await client.inbox!();
      present(page.data, away);
      return page.cursor;
    };
    let cursor: number | undefined;
    try {
      cursor = await readUnread(true);
    } catch {
      // The feed still runs; its first event, or a reset, catches up.
    }
    if (signal.aborted || !client.events) return;
    try {
      for await (const e of client.events({ after: cursor, signal })) {
        // An inbox message's seq is its event's.
        if (e.type === 'inbox.message') present([{ ...(e.data as unknown as AgentInboxMessage), seq: e.seq }], false);
        // The agent could not serve our position: what we may have missed
        // is in the inbox itself (and the task and activity lists).
        else if (e.type === 'reset') {
          watch?.reset();
          await readUnread(false).catch(() => undefined);
        }
        // A task changed, a turn started: the background work's.
        else watch?.event(e);
      }
    } catch {
      // A 4xx: this agent no longer serves the feed. Nothing to say at the
      // prompt about it; /inbox still reads the inbox.
    }
  }

  const stop = (): void => {
    ac?.abort();
    ac = null;
    current = undefined;
  };
  return {
    follow(client) {
      if (client === current) return;
      stop();
      if (!client?.inbox) return;
      current = client;
      ac = new AbortController();
      void run(client, ac.signal);
    },
    stop,
  };
}

let knownAgentIds: string[] = [];
// agentId → sealId, for completing what `cred <agent> …` last read.
const knownSeals = new Map<string, string>();
const rememberAgentIds = (rows: Array<{ agentId?: unknown; sealId?: string }>): void => {
  const ids = rows.map((r) => String(r.agentId ?? '')).filter((x) => x && x !== 'undefined');
  if (ids.length) knownAgentIds = [...new Set(ids)];
  for (const r of rows) if (r.sealId && r.agentId !== undefined && r.agentId !== null) knownSeals.set(String(r.agentId), r.sealId);
};
type PayWay = '0g-account' | 'deposit';
interface OwnAgent { agentId: string | undefined; sealId: `0x${string}`; sandboxId: string | null; payFrom: PayWay | null }
let ownAgents: OwnAgent[] = [];
const rememberMine = (rows: Awaited<ReturnType<AgenticID['agent']['listMyDeployments']>>): void => {
  rememberAgentIds(rows);
  ownAgents = rows.map((r) => ({
    agentId: r.agentId === undefined || r.agentId === null ? undefined : String(r.agentId),
    sealId: r.sealId, sandboxId: r.sandboxId ?? null, payFrom: r.payFrom ?? null,
  }));
};
let runningNow: number | null = null;
function noteRunning(rows: ReadonlyArray<{ phase: string; payFrom?: '0g-account' | 'deposit' | null }>): void {
  runningNow = burnAndRunway(rows as Array<{ phase: string; payFrom: '0g-account' | 'deposit' | null }>, 1n, null).depositRunning;
}
export function accountRunway(rc: { prepaidBalanceWei: bigint | null; costPerMinWei: bigint; estimatedRunwayMinutes: number | null }, running: number | null = runningNow, availableWei: bigint | null = null): number | null {
  // What can be spent (the provider's available balance: the prepaid less
  // what is owed or queued) when known, else the prepaid balance.
  const spendable = availableWei ?? rc.prepaidBalanceWei;
  if (spendable == null || rc.costPerMinWei <= 0n) return rc.estimatedRunwayMinutes;
  return Number(spendable / (rc.costPerMinWei * BigInt(Math.max(1, running ?? 1))));
}

/** The prepaid balance the sandboxes can still spend (attestor effective balance), null when unreadable. */
async function availableBalance(ag: AgenticID): Promise<bigint | null> {
  return ag.getEffectiveBalance().then((e) => e.availableWei, () => null);
}

/** Below this the provider refuses to create or start a sandbox (the deploy preflight's minimum). */
const SPENDABLE_MIN_WEI = parseEther('0.1');
/**
 * What can be spent is under the 0.1 OG a sandbox needs: how much of the
 * prepaid is owed or queued, when some is (else it is simply low).
 */
export function spentAlert(prepaidWei: bigint | undefined, available: bigint): string {
  const availableWei = available < 0n ? 0n : available; // owed beyond the prepaid: none of it can be spent
  const held = prepaidWei !== undefined && prepaidWei > availableWei ? prepaidWei - availableWei : 0n;
  if (held > 0n) return `the sandbox balance is spent (${availableWei > 0n ? `${cardOg(availableWei)} left; ` : ''}${prepaidWei! - held === 0n ? 'all' : cardOg(held)} of the ${cardOg(prepaidWei!)} prepaid owed or queued): sandboxes can be stopped — deposit`;
  return `the sandbox balance is under 0.1 OG (${cardOg(availableWei)}): sandboxes can be stopped — deposit`;
}
// The session's agent, for `/cred …` completion.
let sessionSealId: string | null = null;

/** Ctrl-C at an empty prompt: what to say at the first press, and at a second within two seconds the way out of this
 *  layer. The count starts again after it, so one press too many never leaves two layers. Exported for the tests. */
export function ctrlCSteps(): (inSession: boolean, now: number) => 'back' | 'exit' | string {
  let last: { at: number; inSession: boolean } | null = null;
  return (inSession, now) => {
    const again = last !== null && last.inSession === inSession && now - last.at < 2000;
    last = again ? null : { at: now, inSession };
    if (again) return inSession ? 'back' : 'exit';
    return inSession ? '(press Ctrl-C again to go back to your agents)' : '(press Ctrl-C again to exit)';
  };
}
/** Entry names for completion: of `agent` (L1), or of the session's agent. */
const credNamesFor = (agent?: string): string[] => {
  const seal = agent === undefined ? sessionSealId : (agent.startsWith('0x') ? agent : knownSeals.get(agent));
  return seal ? cachedCredNames(seal) : [];
};
const AGENT = (): string[] => knownAgentIds;

// Model ids for `model=` completion. Filled once, best-effort, from the router
// catalog (chat models only — it also lists image/audio ones). Completion is
// synchronous, so this must be a plain cache: a fire-and-forget refresh on
// REPL entry populates it, and until it lands `model=<tab>` simply offers
// nothing rather than blocking on the network.
let chatModelIds: string[] = [];
let completionProvider = '0g-compute';
const providerModelIds: Record<string, string[]> = {};
let knownProviders: InferenceProvider[] = listInferenceProviders();
/** How long the providers read last do for a list and its questions; what is signed reads them anew. */
const PROVIDERS_STAND_MS = 60_000;
function prefetchModelIds(ag: AgenticID): void {
  completionProvider = loadConfig().inferenceProvider ?? '0g-compute';
  chatModelIds = providerModelIds[completionProvider] ?? [];
  ag.agent.refreshProviders({ maxAgeMs: PROVIDERS_STAND_MS }).then((providers) => {
    knownProviders = providers;
    for (const provider of providers) {
      cachedModelCaps(ag, provider.id).then((caps) => {
        providerModelIds[provider.id] = caps.filter((m) => m.chat).map((m) => m.id);
        if (provider.id === completionProvider) chatModelIds = providerModelIds[provider.id];
      }).catch(() => { /* completion must not block the prompt */ });
    }
  }).catch(() => { /* only completions; explicit operations refresh strictly */ });
}
const CRED_SUBS = ['ls', 'set ', 'rm ', 'connect ', 'disconnect ', 'reveal ', 'pending', 'approve ', 'deny ', 'log', 'presets'];
/** An agent's id, and after it `words`; nothing after those. */
const agentThen = (words: string[], alone: string[] = []) => (rest: string): string[] => {
  const sp = rest.indexOf(' ');
  return sp === -1 ? [...AGENT(), ...alone] : words.map((w) => `${rest.slice(0, sp)} ${w}`).filter((c) => c.startsWith(rest));
};
const PAY_WORDS = ['pay=0g-account', 'pay=deposit'];
export const L1_ARGS: Record<string, string[] | ((rest: string) => string[])> = {
  account: ['topup ', 'allow ', 'revoke'],
  allowance: agentThen([]),
  storage: agentThen(['open', 'accept '], ['offer ']),
  use: AGENT, hello: AGENT, start: agentThen(PAY_WORDS), stop: AGENT, reset: agentThen(PAY_WORDS), status: AGENT,
  retry: AGENT, clone: AGENT, transfer: AGENT, call: AGENT, rate: AGENT,
  grant: AGENT, revoke: AGENT, authorizer: AGENT, settings: AGENT,
  cred: () => [...AGENT(), 'pending', 'notify ', 'presets'],
  list: ['--all', '--running', '--all --running'],
  help: () => ['all', ...L1_WORDS.map((w) => w.trim())],
};
export const L2_ARGS: Record<string, string[] | ((rest: string) => string[])> = {
  '/storage': ['open', 'accept '],
  '/use': () => AGENT(),
  '/help': () => ['all', ...L2_WORDS],
  '/hello': ['full'],
  '/think': ['low', 'high', 'max', 'default'],
  '/cancel': ['all'],
  '/inbox': ['all'],
  '/notices': ['all'],
  '/settings': ['provider=', 'model=', 'thinking=', 'others=', 'sealed=', 'harness='],
  '/restart': ['harness', 'sealed'],
  '/merge': ['status'],
  '/cred': CRED_SUBS,
  '/files': ['inbox', 'auto', 'auto on', 'auto off'],
  // What the outbox held when /files listed it or a turn reported it.
  '/download': () => outboxNames,
  // Subcommands; after `switch `, the sessions numbered as last shown (the
  // offer is a list shown too, when no /sessions list was).
  '/sessions': (rest: string) => {
    const offer = sessionCompletions(sessionsSeen, rest, sessionsShown);
    if (rest.startsWith('switch ') && !sessionsShown && sessionsSeen.length) sessionsShown = shownSessions(sessionsSeen);
    return offer;
  },
  '/tasks': () => ['list', 'all', 'new ', 'new --title ', ...['show', 'input', 'cancel', 'archive'].flatMap((w) => [`${w} `, ...tasksSeen.map((id) => `${w} ${id}`)])],
  '/steps': () => tasksSeen.flatMap((id) => [id, `${id} full`]),
  '/answer': () => tasksSeen,
  '/proposals': () => ['list', 'auto on', 'auto off', ...['show', 'approve', 'reject', 'revert'].flatMap((w) => [`${w} `, ...proposalsSeen.map((id) => `${w} ${id}`)])],
};
/** Each agent's session history (↑), kept apart from the manager's. */
const sessionHistories = new Map<string, string[]>();
/** The sessions last listed in this agent's session, for `/sessions` completion. */
let sessionsSeen: AgentSession[] = [];
/** The `/sessions` list last shown in this agent's session, in its order:
 *  what `/sessions switch <#>` counts in. */
let sessionsShown: ShownSession[] | null = null;
let proposalsSeen: string[] = [];
// The ids of the agent's tasks last listed or made here, for Tab after /tasks show|input|cancel|archive and /steps.
let tasksSeen: string[] = [];
/** The outbox names last seen in this session (/files, a turn's notice), for completion. */
let outboxNames: string[] = [];
let activeArgs: Record<string, string[] | ((rest: string) => string[])> = L1_ARGS;

const YES_NO = ['yes', 'no'];
const CRED_VALUES: Record<string, () => string[]> = {
  preset: () => Object.keys(CRED_PRESETS),
  use: () => ['inject', 'token_only', 'sign'],
  reveal: () => YES_NO,
  writeback: () => YES_NO,
  path: () => YES_NO,
};

/**
 * Completes the words after `cred <agent>` or `/cred`: the subcommand, then
 * an entry name (`model` included), then `k=v` options with their known
 * values. `words` ends with the word being typed; `names` are the entries
 * the last read of this agent's set returned.
 */
export function completeCred(words: string[], names: string[], providers: string[]): string[] {
  const word = words[words.length - 1] ?? '';
  const pick = (list: string[]) => list.filter((c) => c.startsWith(word));
  if (words.length <= 1) return pick(CRED_SUBS);
  const [sub, name] = words;
  const isModel = name === 'model' || !!name?.startsWith('model.');
  const providerArg = () => (word.startsWith('provider=') ? pick(providers.map((p) => `provider=${p}`)) : pick(['provider=']));
  switch (sub) {
    case 'set':
      if (words.length === 2) return pick(['model ', ...names.filter((n) => !n.startsWith('model.')).map((n) => `${n} `)]);
      if (isModel) return providerArg();
      {
        const eq = word.indexOf('=');
        if (eq > 0 && CRED_VALUES[word.slice(0, eq)]) return pick(CRED_VALUES[word.slice(0, eq)]().map((v) => `${word.slice(0, eq)}=${v}`));
        return pick([...CRED_KEYS].map((k) => `${k}=`));
      }
    case 'rm':
      if (words.length === 2) return pick(['model ', ...names.filter((n) => !n.startsWith('model.')).map((n) => `${n} `)]);
      return isModel ? providerArg() : [];
    case 'reveal':
      if (words.length === 2) return pick(names.filter((n) => !n.startsWith('model.')).map((n) => `${n} `));
      return words.length === 3 ? pick(['on', 'off']) : [];
    case 'connect':
    case 'disconnect':
      return words.length === 2 ? pick(names.filter((n) => !n.startsWith('model.')).map((n) => `${n} `)) : [];
    default:
      return [];
  }
}

// Commands whose LATER arguments also complete (the generic rule is "first
// argument only; the rest is free-form" — right for prompts and amounts,
// wrong for settings' k=v list, where the keys are a closed set the user
// should never have to remember).
const SETTING_KEYS = ['provider=', 'model=', 'thinking=', 'others=', 'sealed=', 'harness=', 'versions'];
const TAIL_ARGS: Record<string, string[]> = {
  'settings': SETTING_KEYS,  // L1: settings <agent> k=v k=v …
  '/settings': [...SETTING_KEYS, 'subagents'], // L2: /settings k=v k=v …, /settings subagents (the picker)
};

// completeTail finishes the word being typed in a k=v run: key names, and
// the value set for thinking=.
export function completeTail(cmd: string, word: string, models: string[], providers = knownProviders.map((p) => p.id)): string[] {
  const keys = TAIL_ARGS[cmd];
  if (!keys) return [];
  // Value completion for the keys whose values are a known set. thinking is a
  // fixed trio; model and provider suggestions come from the registry.
  // others= is opaque JSON — nothing to suggest.
  if (word.startsWith('thinking=')) {
    return ['low', 'high', 'max'].map((v) => 'thinking=' + v).filter((c) => c.startsWith(word));
  }
  if (word.startsWith('model=')) {
    const hits = models.map((id) => 'model=' + id).filter((c) => c.startsWith(word));
    return hits.length ? hits : ['model='];
  }
  if (word.startsWith('provider=')) {
    return providers.map((provider) => `provider=${provider}`).filter((candidate) => candidate.startsWith(word));
  }
  const hits = keys.filter((c) => c.startsWith(word));
  return hits.length ? hits : keys;
}

// completeLine is the whole completer as a pure function, so the dispatch — the
// part that has now broken twice — is unit-testable without a tty. The live
// completer is a one-line adapter that hands it the mutable module state.
export function completeLine(
  line: string,
  state: { completions: string[]; args: Record<string, string[] | ((rest: string) => string[])>; models: string[]; provider?: string; providerModels?: Record<string, string[]>; providers?: string[]; credNames?: (agent?: string) => string[] },
): [string[], string] {
  const sp = line.indexOf(' ');
  if (sp === -1) {
    const hits = state.completions.filter((c) => c.startsWith(line));
    // One command fits: it is completed with a space after it, as a shell does.
    if (hits.length === 1 && line) return [[hits[0].endsWith(' ') ? hits[0] : `${hits[0]} `], line];
    return [hits.length ? hits : state.completions, line];
  }
  const cmd = line.slice(0, sp);
  const rest = line.slice(sp + 1);
  const word = rest.slice(rest.lastIndexOf(' ') + 1);
  // k=v commands (settings / /settings) complete keys AND values at every
  // position. The exception is L1 `settings <agent> …`, whose first token is
  // the agent id; the in-session `/settings` has no agent token, so its first
  // word is already k=v. This split is exactly what broke `/settings model=`.
  const firstTokenIsAgent = cmd === 'settings' && !rest.includes(' ');
  if (TAIL_ARGS[cmd] && !firstTokenIsAgent) {
    const provider = rest.match(/(?:^|\s)provider=([^\s]+)/)?.[1] ?? state.provider ?? '0g-compute';
    const models = state.providerModels?.[provider] ?? (provider === (state.provider ?? '0g-compute') ? state.models : []);
    const hits = completeTail(cmd, word, models, state.providers);
    return hits.length ? [hits, word] : [[], line];
  }
  // `cred <agent> …` / `/cred …`: the subcommand, then names and options.
  if ((cmd === 'cred' && rest.includes(' ')) || cmd === '/cred') {
    const words = rest.split(' ');
    const agent = cmd === 'cred' ? words.shift() : undefined;
    // `cred pending|notify|presets …` name no agent.
    if (agent && ['pending', 'notify', 'presets'].includes(agent)) return [[], line];
    const providers = state.providers ?? knownProviders.map((p) => p.id);
    const hits = completeCred(words, state.credNames?.(agent) ?? [], providers);
    if (words.length <= 1 && !hits.length) return [CRED_SUBS, word];
    return [hits, word];
  }
  // `/attach <path …>`: the path being typed, from the local filesystem.
  if (cmd === '/attach') {
    const hits = completePath(word);
    if (!rest.includes(' ') && rest && 'clear'.startsWith(rest)) hits.unshift('clear');
    return [hits, word];
  }
  const cand = state.args[cmd];
  const list = typeof cand === 'function' ? cand(rest) : (cand ?? []);
  const hits = list.filter((c) => c.startsWith(rest));
  // What was typed up to its last space is shared by the candidates that
  // match: only what follows is offered (`/sessions switch ` lists the
  // sessions, not `switch …` each).
  const cut = hits.length ? rest.lastIndexOf(' ') + 1 : 0;
  return cut ? [hits.map((c) => c.slice(cut)), rest.slice(cut)] : [hits.length ? hits : list, rest];
}

/**
 * Set readline's command history aside until the returned function is
 * called: a question's answer and a wait are no place for a recalled command
 * (↑ at a question put an old command into the answer; ↑ during a wait drew
 * one under the wait's output, a line nothing would take). `keepNew`: lines
 * entered meanwhile stay, newest first (type-ahead during a wait); without
 * it they are dropped (a question's answer). null when there is no history.
 * Exported for the tests.
 */
export function historyAside(rl: object | null | undefined): ((keepNew: boolean) => void) | null {
  const h = (rl as { history?: unknown } | null | undefined)?.history;
  if (!Array.isArray(h)) return null;
  const kept = h.splice(0);
  let done = false;
  return (keepNew: boolean) => {
    if (done) return;
    done = true;
    const added = keepNew ? h.splice(0) : (h.splice(0), []);
    h.push(...added, ...kept);
  };
}

/** The shell's Tab completion with its current state (the level's words,
 *  argument lists, models, providers, credential names). */
function shellComplete(line: string): [string[], string] {
  // At a question (a wizard's, an amount) the shell's commands are no answer.
  if (activeAsk?.waiting?.()?.kind === 'q') return [[], line];
  return completeLine(line, { completions: activeCompletions, args: activeArgs, models: chatModelIds, provider: completionProvider, providerModels: providerModelIds, credNames: credNamesFor });
}

// The live readline interface — askSecret scrubs submitted secrets out of
// its history (display masking alone leaves the plaintext one ↑ away).
let activeRl: readline.Interface | null = null;
// The shell's line queue: a turn's live prompt shows what waits in it.
let activeAsk: Ask | null = null;
// The Ink session view while it is up (inkView.ts): everything printed goes
// to its transcript, and the keys to it.
let activeInk: InkScreen<Ask> | null = null;
// While a command that only reads runs during a turn: where its output goes
// (gathered, then printed above the prompt as one block).
let outRedirect: ((s: string) => void) | null = null;

/**
 * Print a block above the live prompt, keeping what the user has typed. The
 * prompt and its input are erased from their first row down, the block is
 * written, and readline redraws the prompt below it. Its redraw first moves
 * up as many rows as the cursor sat below the prompt's first row (the
 * prompt's own leading newline counts), so that many blank rows are left for
 * it to land on. Without a terminal there is no prompt to keep: the block is
 * just written. `rl`/`output` are the session's; exported for the tests,
 * which pass a readline over a captured stream.
 */
export function printAbovePrompt(
  text: string,
  rl: readline.Interface | null = activeRl,
  output: NodeJS.WritableStream = process.stdout,
): void {
  if (activeInk && rl === activeRl) { activeInk.print(text); return; }
  if (!rl || !rl.terminal) {
    output.write(text.startsWith('\n') ? text : `\n${text}`);
    return;
  }
  const { rows } = rl.getCursorPos();
  readline.moveCursor(output, 0, -rows);
  readline.cursorTo(output, 0);
  readline.clearScreenDown(output);
  // Broken between words, unless it carries the shell's own sequences (a link).
  const shown = /\x1b/.test(text) ? text : wrapText(text, Math.max(20, ((output as { columns?: number }).columns || 80) - 1));
  output.write(shown.endsWith('\n') ? shown : `${shown}\n`);
  output.write('\n'.repeat(rows));
  rl.prompt(true);
}
import type { CommandContext } from '../types';
import { cellText, cleanCell, cleanStream, listCells, listHeader, listLayout, ownerColumnWidth, sealToAgentMap, type ListLayout } from './cells';
import { CONT_PROMPT, LiveTurn, PlainTurn, fitRow, liveKeys, textCols, wrapProse, wrapText, wrapWords, type LiveInput, type LiveState, type TurnView } from '../livePrompt';
import { INK_PROMPT, pushScreen, MIN_COLS, MIN_ROWS, inkLoadError, loadInk, openInkScreen, type InkCard, type InkScreen, type Key as InkKey } from '../inkView';
import { ownerRows, replyRows, toolName, toolRows, type ToolCallView } from '../transcript';
import { fullResults, onBrowserHandoff, openPage } from '../handoff';
import { makeWorkWatch, waitsOnOwner, type WaitingRecord } from '../taskNotices';
import { OUTBOX_POLL_MS, makeOutboxSync, renderOutboxEvent, supportsHyperlinks, tildePath, type OutboxSync } from '../outboxSync';

/**
 * The providers rows of whoami and login: one row per provider the platform
 * lists, in registry order — `<id>  key set` or `<id>  no key` (`hasKey`
 * never returns a value) — with `(default)` after the one deploy offers
 * first: the configured default, else the first listed, as
 * pickInferenceProvider falls back. An agent's own keys are `cred <agent>`.
 * Exported for the tests.
 */
export function providerKeyRows(dflt: string, ids: readonly string[], hasKey: (id: string) => boolean): string[] {
  const marked = ids.includes(dflt) ? dflt : ids[0];
  const names = ids.map((id) => (id === marked ? `${id} (default)` : id));
  const w = Math.max(0, ...names.map((n) => n.length)) + 2;
  return names.map((n, i) => n.padEnd(w) + (hasKey(ids[i]) ? 'key set' : 'no key'));
}

/** `rows` under a `label` column `width` wide: the label on the first row, the rest aligned under it. */
function labelled(label: string, width: number, rows: readonly string[]): string[] {
  return rows.length ? rows.map((r, i) => (i ? ''.padEnd(width) : label.padEnd(width)) + r) : [label.padEnd(width) + '(none listed)'];
}

/** Every column, OWNER 24 wide: the REPL listing's layout when no terminal
 *  width is given (piped output, the tests). */
const ALL_COLUMNS = listLayout(undefined, 2, 24);

/** The REPL listing's header line, aligned with {@link renderListRow}. */
export function renderListHeader(layout: ListLayout = ALL_COLUMNS): string {
  return `  ${listHeader(layout)}\n`;
}

/**
 * One row of the REPL's agent listing. Exported for the tests: this IS the
 * renderer the interactive loop prints. Its cells go through ./cells, shared
 * with `list`: a name cannot forge rows in this listing either, and an
 * agent-owned agent reads the same way — its OWNER is another row's
 * AGENTSEAL, annotated `⇄ #<agentId>` (`sealToAgent`, from the full listing).
 * An unminted row shows its sealId PREFIX (`0x` + 10 hex) as its id, the form
 * commands accept as a reference (F12). AGENTSEAL is the agent's on-chain
 * signing address. `layout` fits the columns to the terminal (./cells).
 */
export function renderListRow(
  r: {
    agentId: bigint | number | null; phase?: string | null; sealId: string; name?: string | null;
    framework?: string | null; agentSeal?: string | null;
  },
  owner: string | null | undefined,
  owned = ' ',
  sealToAgent: ReadonlyMap<string, string> = new Map(),
  layout: ListLayout = ALL_COLUMNS,
): string {
  return `${owned} ${listCells(r, owner, sealToAgent, layout, '')}\n`;
}

const sbid = (url: string): string | undefined => url.match(/8080-([^.]+)\./)?.[1];

const og = (wei: bigint | null | undefined): string => (wei == null ? 'n/a' : `${(Number(wei) / 1e18).toFixed(6)} OG`);
/** The shell's question: the answer to q. fresh asks for a line typed after
 *  q is shown (see run); main is the shell's own prompt; message is the agent
 *  prompt, whose answer may span lines; cancel rejects the question waiting,
 *  if any other than a prompt, and says whether it did. */
type Ask = ((q: string) => Promise<string>) & {
  fresh?: (q: string) => Promise<string>;
  /** A question that only what is entered after it is shown answers (a secret to paste): nothing typed ahead is taken, and stays queued; a paste is an answer. */
  afterShown?: (q: string) => Promise<string>;
  main?: (q: string) => Promise<string>;
  message?: (q: string) => Promise<Entry>;
  cancel?: () => boolean;
  /** While no question is up (a turn runs), hand each finished entry to
   *  `take` first: true means it took it, false that it waits for the next
   *  prompt as before. null stops. */
  whileBusy?: (take: ((e: Entry) => boolean) | null) => void;
  /** Put an entry back to wait for the next prompt. */
  later?: (e: Entry) => void;
  /** Entries already handed to the agent (taken as new messages, queued on
   *  its side): ↑ takes the newest back only by cancelling the agent's copy
   *  first. Set while a turn runs. */
  held?: { count(): number; takeBack(): boolean } | null;
  /** A message taken back from the agent, into the empty box (or, when
   *  something is being edited, to wait for the next prompt). */
  putBack?: (text: string) => void;
  /** The lines of a message begun and not sent yet (during a turn). */
  drafting?: () => string[];
  /** Entries waiting for the next prompt, oldest first. */
  queued?: () => Entry[];
  /** Take the newest waiting entry back to be edited (its last line on the
   *  line being edited, the others as the message's earlier lines); false
   *  when none waits or something is being edited. */
  recall?: () => boolean;
  /** What is being edited (earlier lines and the line) waits for the next
   *  prompt as an entry; false when there is nothing. */
  queueEdit?: () => boolean;
  /** Every waiting entry back to be edited, as one message ahead of what is
   *  being edited (a turn was interrupted: nothing goes on its own); how
   *  many there were. */
  recallAll?: (extra?: readonly string[], form?: (text: string) => string) => number;
  /** Empty the message being typed (its earlier lines too); false when there is nothing. */
  clearBox?: () => boolean;
  /** Backspace at the start of a message's line: it joins the line before; false when there is none. */
  unwind?: () => boolean;
  /** The shell's prompt now says q (its status changed): redrawn in place
   *  when it is up, used from the next prompt otherwise. */
  retitle?: (q: string) => void;
  /** The question up, if any: its kind and its text. */
  waiting?: () => { kind: 'q' | 'main' | 'message'; q: string } | null;
  /** Take every entry waiting for the next prompt out of the queue. */
  drain?: () => Entry[];
};

/** What the owner entered: its text (newlines kept), whether it spans lines,
 *  and whether any of it was pasted. Multiline documents stay messages;
 *  pasting a single command or its arguments does not change its meaning. */
export type Entry = {
  text: string; multi: boolean; pasted: boolean;
  /** Entered while a turn ran (queued, put back, or a command that waits for
   *  its end): never the answer to a question asked after it. */
  during?: boolean;
};

const TEXT_COMMAND = /^\/tasks\s+(?:new|input)\s/;

export function titledPrompt(text: string): { title?: string; prompt: string } {
  const m = text.match(/^--title(?:=|\s+)(?:"([^"]*)"|'([^']*)'|(\S+))(?:\s+([\s\S]*))?$/);
  if (!m) return { prompt: text };
  const title = (m[1] ?? m[2] ?? m[3] ?? '').trim();
  return { ...(title ? { title } : {}), prompt: (m[4] ?? '').trim() };
}

export function textAfterWords(text: string, n: number): string {
  return (text.match(new RegExp(`^(?:\\S+\\s+){${n}}([\\s\\S]*)$`))?.[1] ?? '').trim();
}

/** Trailing paste newlines do not turn a single slash command into a document; `/tasks new` and `/tasks input` take several lines. */
export function commandEntry(e: Entry): boolean {
  const text = e.text.trim();
  return text.startsWith('/') && (!/[\r\n]/.test(text) || TEXT_COMMAND.test(text));
}

/** Shell quotes, plus Markdown's inline-code wrapper when copying an id. */
function commandId(line: string): string | undefined {
  return tokenize(line)[1]?.replace(/^`([^`]+)`$/, '$1');
}

/** Whether an entry finished during a turn goes into that turn (steer): any
 *  message, but not an empty line or a command typed alone on its line —
 *  those wait for the next prompt, as before. */
export function steerable(e: Entry): boolean {
  const t = e.text.trim();
  if (!t) return false;
  // A dragged file's path first is a message, not a command.
  return !commandEntry(e) || findDroppedFiles(t).some((p) => typeof p !== 'string');
}

/** An answer to a signing question this soon after it is shown was typed before it. */
const READ_MS = 300;
/** The prompt of a message's next line. */
const CONT = CONT_PROMPT;
/** The terminal's bracketed paste mode (xterm): on, off. */
const PASTE_ON = '\x1b[?2004h';
const PASTE_OFF = '\x1b[?2004l';
/** On a terminal that does not mark pastes: a chunk that comes within this
 *  long of a pasted one is still that paste (a long paste arrives in several
 *  reads; an Enter typed after it comes much later). */
const PASTE_GAP_MS = 30;
/** A question answered yes or no. */
const YES_NO_QUESTION = /\[(?:y\/n|y)\]/i;

type Key = { name?: string; meta?: boolean; ctrl?: boolean; sequence?: string };
type KeySource = {
  on(ev: 'keypress', f: (s: string | undefined, key: Key | undefined) => void): unknown;
  prependListener?(ev: 'keypress', f: (s: string | undefined, key: Key | undefined) => void): unknown;
};

/**
 * The shell's `ask` as a QUEUE, not rl.question: lines that arrive while no
 * question is pending (piped input racing the ~4s async banner) used to be
 * consumed by readline with no listener and silently dropped — commands
 * vanished with exit 0 (feedback.md F5). Buffer them instead.
 *
 * ask.fresh is for a question whose answer signs something: on a terminal
 * (tty), what was typed before it is shown (during a turn, say) is not its
 * answer — neither a whole line, nor keys not yet sent with Enter, nor a line
 * that comes in too soon after it to have been typed for it, nor a paste. A
 * terminal whose line editing the shell does not do (its output is
 * redirected) holds such keys itself, so there it is not asked at all.
 *
 * Several lines, on a terminal (keys, the session's keypresses: given, the
 * shell does it): ask.message (the agent prompt) takes a message of several
 * lines. A paste is one block, newlines kept, sent with the next Enter: the
 * terminal marks it (bracketed paste, which run turns on), or, where it does
 * not, lines that come in one read, or reads close behind a pasted one, are
 * one. A line ending in \ and Option/Alt+Enter go on to a new line. Lines
 * already entered are not edited again (readline edits one line). Every other
 * question takes one line: several pasted lines are not its answer, and a
 * paste does not answer a yes/no question. Without keys (piped input) every
 * line is one answer, as before.
 *
 * `boxed`: the line being edited is drawn by the Ink session view
 * (inkView.ts), which shows the message's earlier lines itself, so nothing
 * readline would need to show them is written; `echo` puts what a question
 * was given into the transcript (readline leaves it on the screen as typed);
 * `say` is where the queue's own notes go (default: the shell's output).
 */
export function lineQueue(
  rl: {
    on(ev: 'line', f: (l: string) => void): unknown; on(ev: 'close', f: () => void): unknown; setPrompt(q: string): void; prompt(preserveCursor?: boolean): void;
    terminal?: boolean;
  },
  tty: () => boolean,
  keys?: KeySource,
  opts: { boxed?: boolean; echo?: (kind: 'q' | 'main' | 'message', q: string, e: Entry) => void; say?: (s: string) => void } = {},
): Ask {
  const { boxed = false, echo, say = out } = opts;
  type Kind = 'q' | 'main' | 'message';
  const pending: Entry[] = [];
  const waiters: Array<{ res: (e: Entry) => void; rej: (e: Error) => void; kind: Kind; q: string; first: string }> = [];
  const edit = rl as { line?: unknown; cursor?: unknown; prevRows?: unknown; history?: unknown; expand?: (t: string) => string; multiHistory?: boolean; mayWalk?: () => boolean; recalled?: (text: string) => void; current?: () => string; hist?: unknown };
  // readline keeps keys typed so far as the line being edited (and would
  // show them after the next question, ready for Enter), and its offset from
  // the last redraw (which would move that question up over lines printed
  // since).
  const clearEdit = (): void => {
    if (typeof edit.line === 'string') edit.line = '';
    if (typeof edit.cursor === 'number') edit.cursor = 0;
    if (typeof edit.prevRows === 'number') edit.prevRows = 0;
  };
  // What is typed, a file's token in it (the Ink view's `[Image #1]`) back to its path.
  const editLine = (): string => (typeof edit.line === 'string' ? (typeof edit.expand === 'function' ? edit.expand(edit.line) : edit.line) : '');

  let draft: string[] = []; // a message's lines before its last Enter
  let draftPasted = false;
  let touched = false; // the line being edited holds pasted characters
  let pasting = false; // between the terminal's paste-start and paste-end
  let pasteLines: string[] = [];
  const multiline = (): boolean => !!keys && rl.terminal !== false && tty();
  const messageHere = (): boolean => !waiters[0] || waiters[0].kind === 'message';

  const accepts = (w: { kind: Kind; q: string }, e: Entry): string | null => {
    if (w.kind === 'message') return null;
    if (e.multi) return w.kind === 'main' ? 'several lines are not a command' : 'several lines are an answer only at the agent prompt';
    if (e.pasted && YES_NO_QUESTION.test(w.q)) return 'a paste does not answer a yes/no question';
    return null;
  };
  let busy: ((e: Entry) => boolean) | null = null;
  const deliver = (e: Entry): void => {
    const w = waiters[0];
    if (!w) {
      if (busy && busy(e)) return;
      pending.push(busy ? { ...e, during: true } : e);
      return;
    }
    const refused = accepts(w, e);
    if (refused) {
      // Not an answer, and maybe a secret pasted in the wrong place: out of ↑ too.
      if (Array.isArray(edit.history) && (edit.history as string[])[0] === e.text) (edit.history as string[]).shift();
      say(`  (${refused}: type it)\n`);
      rl.setPrompt(w.q);
      rl.prompt();
      return;
    }
    waiters.shift();
    echo?.(w.kind, w.q, e);
    w.res(e);
  };
  // The next line of a message: under its own prompt, when a prompt is up
  // (typed during a turn, it waits for the agent prompt, which shows it).
  const goOn = (): void => {
    if (!waiters[0]) return;
    rl.setPrompt(CONT);
    rl.prompt(true);
  };
  let draftRecalled = false;
  const continued: string[] = [];
  if (edit.multiHistory) {
    edit.mayWalk = () => !draft.length || draftRecalled;
    edit.current = () => [...draft, typeof edit.line === 'string' ? edit.line : ''].join('\n');
    edit.recalled = (text: string) => {
      const lines = text.split('\n');
      const last = lines.pop() ?? '';
      draft = lines;
      draftPasted = false;
      touched = false;
      draftRecalled = lines.length > 0;
      edit.line = last;
      edit.cursor = last.length;
    };
  }
  const remember = (text: string, last: string): void => {
    const h = edit.history;
    if (!edit.multiHistory || !Array.isArray(h)) return;
    if (h[0] === last) h.shift();
    for (const c of continued.splice(0)) { const i = h.indexOf(c); if (i >= 0) h.splice(i, 1); }
    if (h[0] !== text) h.unshift(text);
  };
  // A line the owner ended with Enter (or, without keys, any line).
  const entered = (l: string): void => {
    if (multiline() && messageHere() && l.endsWith('\\')) {
      continued.push(l);
      draftRecalled = false;
      draft.push(l.slice(0, -1));
      draftPasted ||= touched;
      touched = false;
      goOn();
      return;
    }
    if (draft.length) {
      const text = [...draft, l].join('\n');
      const pasted = draftPasted || touched;
      draft = [];
      draftPasted = false;
      draftRecalled = false;
      touched = false;
      remember(text, l);
      deliver({ text, multi: true, pasted });
      return;
    }
    continued.length = 0;
    const pasted = touched;
    touched = false;
    deliver({ text: l, multi: false, pasted });
  };
  // A paste of whole lines has ended; the rest of it, if any, is the line
  // being edited.
  const pasted = (lines: string[]): void => {
    touched = true;
    if (!lines.length) return; // within one line: readline holds it as typed
    const tail = editLine();
    const w = waiters[0];
    if (w && w.kind !== 'message') {
      // One line and its newline: as if typed (a pasted key, an address).
      if (lines.length === 1 && !tail) { touched = false; deliver({ text: lines[0], multi: false, pasted: true }); return; }
      clearEdit();
      say(`\n  (${w.kind === 'main' ? 'several pasted lines are not a command' : 'several pasted lines are an answer only at the agent prompt'}: type it)\n`);
      touched = false;
      rl.setPrompt(w.q);
      rl.prompt();
      return;
    }
    draft.push(...lines);
    draftPasted = true;
    draftRecalled = false;
    if (!w || boxed) return; // during a turn the agent prompt shows it; the Ink view shows it always
    // The pasted lines are on the screen as readline echoed them; say how it
    // is sent, then the line being edited goes on under the next-line prompt.
    if (tail) term('\r\x1b[K');
    // The last pasted line, when no newline ended it, is the line being edited.
    const n = draft.length + (tail ? 1 : 0);
    say(`  [pasted ${n} line${n === 1 ? '' : 's'} · Enter sends]\n`);
    rl.setPrompt(CONT);
    if (typeof edit.cursor === 'number') edit.cursor = tail.length;
    if (typeof edit.prevRows === 'number') edit.prevRows = 0;
    rl.prompt(true);
  };

  // Reads: every keypress and line of one read of stdin comes in one go, so
  // a read is a chunk until the next microtask. On a terminal that does not
  // mark pastes, lines in one chunk (or one line with more typed behind it)
  // are a paste; a chunk close behind a pasted one is still that paste.
  let chunk: { open: boolean; lines: string[]; more: boolean } = { open: false, lines: [], more: false };
  let lastPasteAt = 0;
  const endChunk = (): void => {
    const { lines, more } = chunk;
    chunk = { open: false, lines: [], more: false };
    if (!lines.length) return;
    const now = Date.now();
    if (lines.length > 1 || more || now - lastPasteAt < PASTE_GAP_MS) {
      lastPasteAt = now;
      pasted(lines);
      return;
    }
    entered(lines[0]);
  };
  const inChunk = (): void => {
    if (chunk.open) return;
    chunk.open = true;
    queueMicrotask(endChunk);
  };
  let cursorBefore = -1;
  keys?.prependListener?.('keypress', () => { cursorBefore = typeof edit.cursor === 'number' ? edit.cursor : -1; });
  keys?.on('keypress', (s, key) => {
    if (!multiline()) return;
    if (key?.name === 'backspace' && !key.ctrl && !key.meta && cursorBefore === 0 && !boxed && messageHere()) { ask.unwind?.(); return; }
    // Ctrl-U on a message of several lines clears all of it, not only the
    // line the cursor is on (its earlier lines would go with the next one).
    if (key?.name === 'u' && key.ctrl && !key.meta && draft.length && !boxed && messageHere()) { ask.clearBox?.(); return; }
    if (key?.name === 'paste-start') { endChunk(); pasting = true; pasteLines = []; return; }
    if (key?.name === 'paste-end') {
      pasting = false;
      const lines = pasteLines;
      pasteLines = [];
      // This terminal marked the exact end: a following Enter is a user
      // submission even when both arrived in the same read. The gap
      // heuristic is only for terminals without bracketed paste markers.
      lastPasteAt = 0;
      pasted(lines);
      return;
    }
    if (pasting) return;
    inChunk();
    if ((key?.name === 'return' || key?.name === 'enter') && key.meta) {
      // Option/Alt+Enter: a new line in a message (readline ignores the key).
      if (!messageHere()) return;
      draft.push(editLine());
      draftRecalled = false;
      draftPasted ||= touched;
      touched = false;
      clearEdit();
      if (!waiters[0] || boxed) return;
      say('\n');
      goOn();
      return;
    }
    if (chunk.lines.length && s && !key?.ctrl && !key?.meta && s >= ' ') chunk.more = true;
  });

  rl.on('line', (l) => {
    if (!multiline()) { entered(l); return; }
    if (pasting) {
      pasteLines.push(l);
      // A pasted line is not a line the owner entered: keep it out of ↑.
      if (Array.isArray(edit.history) && edit.history[0] === l) edit.history.shift();
      return;
    }
    inChunk();
    chunk.lines.push(l);
  });
  let stdinClosed = false;
  rl.on('close', () => {
    // EOF while a question is pending — surface the same code rl.question
    // would, which run() already treats as a normal way to leave.
    stdinClosed = true;
    for (const w of waiters.splice(0)) {
      w.rej(Object.assign(new Error('stdin closed'), { code: 'ERR_USE_AFTER_CLOSE' }));
    }
  });
  // A message being written when a question comes (put back after Esc,
  // say): out of the box while the question is asked, back at the next prompt.
  let stashed: { draft: string[]; line: string; pasted: boolean; touched: boolean; recalled: boolean } | null = null;
  const wait = (q: string, kind: Kind, fresh = false): Promise<Entry> => {
    const first = q;
    if (kind === 'q' && multiline()) {
      if (draft.length || editLine()) {
        stashed = { draft, line: editLine(), pasted: draftPasted, touched, recalled: draftRecalled };
        draft = [];
        draftRecalled = false;
        draftPasted = false;
        touched = false;
        clearEdit();
      }
    } else if (stashed && !draft.length && !editLine()) {
      ({ draft } = stashed);
      draftRecalled = stashed.recalled;
      draftPasted = stashed.pasted;
      touched = stashed.touched;
      if (typeof edit.line === 'string') edit.line = stashed.line;
      if (typeof edit.cursor === 'number') edit.cursor = stashed.line.length;
      stashed = null;
    }
    // What was entered during a turn answers no question asked after it (on
    // a terminal): it waits for the prompt. What was typed ahead otherwise
    // does, but not a bare Enter: nobody has seen yet what it would agree to.
    const next = (): Entry | undefined => {
      // A secret's question takes nothing typed ahead (an Enter pressed while
      // it was not up yet would answer it empty): it stays for the prompt.
      if (fresh) return undefined;
      if (kind !== 'q' || !multiline()) return pending.shift();
      for (let at = 0; at < pending.length;) {
        if (pending[at].during) { at += 1; continue; }
        const [e] = pending.splice(at, 1);
        if (e.text.trim()) return e;
      }
      return undefined;
    };
    for (let buffered = next(); buffered !== undefined; buffered = next()) {
      const refused = accepts({ kind, q }, buffered);
      if (refused) { say(`  (an earlier entry was dropped: ${refused})\n`); continue; }
      // At the agent prompt on a terminal, the messages that waited (typed
      // while nothing took them, or put back) go as one, blank lines between;
      // a command among them stays its own entry.
      if (kind === 'message' && multiline() && steerable(buffered)) {
        while (pending.length && steerable(pending[0])) {
          const next = pending.shift()!;
          buffered = { text: `${buffered.text}\n\n${next.text}`, multi: true, pasted: buffered.pasted || next.pasted };
        }
      }
      if (echo) echo(kind, q, buffered);
      // keep the transcript readable in pipes/logs; a long one shortened on a terminal
      // (a dragged file by its name on a terminal).
      else say(`${q}${multiline() ? collapsed(droppedShown(buffered.text)) : buffered.text}\n`);
      const { during: _during, ...entry } = buffered;
      return Promise.resolve(entry);
    }
    if (stdinClosed) {
      return Promise.reject(Object.assign(new Error('stdin closed'), { code: 'ERR_USE_AFTER_CLOSE' }));
    }
    if (kind === 'message' && draft.length && !boxed) {
      // A message begun during the turn: show what it holds so far.
      say(`${q}${draft.join('\n')}\n`);
      q = CONT;
    }
    // A question's answer is not a command: ↑ at a question recalls no
    // command from the history, and the answer does not join it.
    // (Once: a second question waiting behind the first leaves it to that one.)
    const restore = kind === 'q' && !waiters.some((w) => w.kind === 'q') ? historyAside(edit) : null;
    rl.setPrompt(q);
    // A line typed during a turn is shown again with the cursor where it was.
    rl.prompt(kind === 'message' && (q === CONT || editLine() !== ''));
    return new Promise((res, rej) => waiters.push({
      res: (e) => { restore?.(false); res(e); },
      rej: (e) => { restore?.(false); rej(e); },
      kind, q, first,
    }));
  };
  const ask: Ask = (q: string): Promise<string> => wait(q, 'q').then((e) => e.text);
  ask.afterShown = (q: string): Promise<string> => wait(q, 'q', true).then((e) => e.text);
  ask.main = (q: string): Promise<string> => wait(q, 'main').then((e) => e.text);
  ask.message = (q: string): Promise<Entry> => wait(q, 'message');
  ask.whileBusy = (take) => { busy = take; };
  ask.later = (e) => { pending.push({ ...e, during: true }); };
  ask.drafting = () => [...draft];
  ask.queued = () => [...pending];
  ask.waiting = () => (waiters[0] ? { kind: waiters[0].kind, q: waiters[0].q } : null);
  ask.drain = () => pending.splice(0);
  ask.recall = (): boolean => {
    if (waiters[0] || draft.length || editLine()) return false;
    // Nothing waits here: the newest one with the agent, if any (taken back
    // by cancelling its copy there; never copied).
    if (!pending.length) return ask.held?.takeBack() ?? false;
    const e = pending.pop()!;
    const lines = e.text.split('\n');
    const last = lines.pop() ?? '';
    draft = lines;
    draftRecalled = false;
    draftPasted = !!lines.length && e.pasted;
    touched = !lines.length && e.pasted;
    if (typeof edit.line === 'string') edit.line = last;
    if (typeof edit.cursor === 'number') edit.cursor = last.length;
    return true;
  };
  ask.putBack = (text: string): void => {
    if (waiters[0]?.kind === 'q' || draft.length || editLine()) { pending.push({ text, multi: text.includes('\n'), pasted: false, during: true }); return; }
    const lines = text.split('\n');
    const last = lines.pop() ?? '';
    draft = lines;
    draftRecalled = false;
    if (typeof edit.line === 'string') edit.line = last;
    if (typeof edit.cursor === 'number') edit.cursor = last.length;
    if (waiters[0] && !boxed && rl.terminal !== false) rl.prompt(true);
  };
  ask.queueEdit = (): boolean => {
    if (waiters[0]) return false;
    const line = editLine();
    if (!draft.length && !line.trim()) return false;
    const e: Entry = { text: [...draft, line].join('\n'), multi: draft.length > 0, pasted: draftPasted || touched };
    draft = [];
    draftRecalled = false;
    draftPasted = false;
    touched = false;
    clearEdit();
    pending.push({ ...e, during: true });
    return true;
  };
  // `form`: how a message comes back into the box (a dragged file by its name, say).
  ask.recallAll = (extra: readonly string[] = [], form: (text: string) => string = (t) => t): number => {
    if (waiters[0]) return 0;
    // Messages come back to edit (`extra` first: sent into the turn and not
    // read); a command that waited stays its own entry and runs at the next
    // prompt, never merged into the text.
    const back = pending.filter((e) => steerable(e));
    if (!extra.length && !back.length) return 0;
    const keep = pending.filter((e) => !steerable(e) && e.text.trim());
    pending.splice(0, pending.length, ...keep);
    const line = editLine();
    // As typed, without the blank lines.
    const lines = [...extra.flatMap((t) => form(t).split('\n')), ...back.flatMap((e) => form(e.text).split('\n')), ...draft, ...(line ? [line] : [])]
      .filter((l) => l.trim() !== '');
    const last = lines.pop() ?? '';
    const pastedAny = back.some((e) => e.pasted) || draftPasted || touched;
    draft = lines;
    draftRecalled = false;
    draftPasted = !!lines.length && pastedAny;
    touched = !lines.length && pastedAny;
    if (typeof edit.line === 'string') edit.line = last;
    if (typeof edit.cursor === 'number') edit.cursor = last.length;
    return extra.length + back.length;
  };
  ask.clearBox = (): boolean => {
    if (!draft.length && !editLine()) return false;
    draft = [];
    draftRecalled = false;
    draftPasted = false;
    touched = false;
    clearEdit();
    const w = waiters[0];
    if (w && !boxed && rl.terminal !== false) {
      // What was typed stays on the screen as it was; a fresh prompt below.
      term('\n');
      rl.setPrompt(w.first);
      rl.prompt();
    }
    return true;
  };
  ask.unwind = (): boolean => {
    if (!draft.length || (typeof edit.cursor === 'number' && edit.cursor !== 0)) return false;
    const prev = draft.pop()!;
    draftRecalled = false;
    if (typeof edit.hist === 'number') edit.hist = -1;
    const line = editLine();
    if (typeof edit.line === 'string') edit.line = prev + line;
    if (typeof edit.cursor === 'number') edit.cursor = prev.length;
    const w = waiters[0];
    if (w && !boxed && rl.terminal !== false) {
      // The line before is on the screen above this one: both go, and the
      // joined line is drawn where the earlier one was.
      term('\r\x1b[2K\x1b[1A\r\x1b[2K');
      if (typeof edit.prevRows === 'number') edit.prevRows = 0;
      rl.setPrompt(draft.length ? CONT : w.first);
      rl.prompt(true);
    }
    return true;
  };
  ask.retitle = (q: string): void => {
    const w = waiters[0];
    if (!w || w.kind === 'q' || w.q === q) return;
    const up = (rl as { getPrompt?: () => string }).getPrompt?.() === w.q;
    w.q = q;
    if (!up) return; // a message's next line is up: the new prompt comes with the next one
    rl.setPrompt(q);
    rl.prompt(true);
  };
  ask.cancel = (): boolean => {
    const i = waiters.findIndex((w) => w.kind === 'q');
    if (i < 0) return false;
    const [w] = waiters.splice(i, 1);
    clearEdit();
    w.rej(cancelled());
    return true;
  };
  ask.fresh = async (q: string): Promise<string> => {
    if (!tty()) return ask(q);
    if (rl.terminal === false) {
      throw new Error('a question that signs is asked only when the session\'s output is a terminal: answer with /cred pending, then /cred approve <id> or /cred deny <id>');
    }
    for (;;) {
      pending.length = 0;
      draft = [];
      draftRecalled = false;
      draftPasted = false;
      touched = false;
      clearEdit();
      const shown = Date.now();
      const a = await wait(q, 'q');
      if (a.pasted && a.text.trim()) {
        say('  (a paste is not an answer to this question: type it)\n');
        continue;
      }
      if (!a.text.trim() || Date.now() - shown >= READ_MS) return a.text;
      say('  (that came in before the question could be read: answer again)\n');
    }
  };
  return ask;
}

/** Writes to the terminal as is: only for the shell's own control sequences.
 *  Under the Ink view its text goes to the transcript (inkView.ts raw). */
const term = (s: string): void => {
  const to = outRedirect as ((t: string) => void) | null;
  if (to) to(s);
  else if (activeInk) activeInk.raw(s);
  else process.stdout.write(s);
};
/**
 * Writes text to the terminal with escape sequences, control characters
 * (newlines and tabs kept) and bidi controls removed. Everything the shell
 * prints goes through here unless it is the shell's own control sequence
 * (term): much of what it prints comes from the agent or its server, and
 * nothing of that may restyle, hide or rewrite what the owner reads.
 */
const out = (s: string): void => term(termWrap(cleanStream(s)));
/** The shell's own whole lines: `out` already wraps them between words. */
const say = out;

/** The session chat goes to as the shell names it: `main`, or the session's title (its short id without one). */
function sessionName(s: Session): string {
  if (!s.sessionId) return MAIN_SESSION;
  return s.sessionTitle ? cleanCell(s.sessionTitle) : shortSessionId(s.sessionId);
}

/** Ctrl-O in the view: the session's files drawer (null outside a session). */
let onCtrlO: (() => void) | null = null;

/** Agents entered in this run: from the second one on, each comes on a new screen. */
let agentsEntered = 0;

/** A new screen (another session's or agent's conversation follows): what the
 *  screen held goes up into the scrollback, which keeps it. Not when the
 *  output is not a terminal. */
function newScreen(): void {
  if (activeInk) activeInk.clearScreen();
  else if (process.stdout.isTTY && !outRedirect) process.stdout.write(pushScreen(process.stdout.rows));
}

/** A dim line of the shell's own: a rule, a note. */
function dimLine(text: string): void {
  if (activeInk) { activeInk.dim(text); return; }
  if (!process.env.NO_COLOR && process.stdout.isTTY) term(`\u001b[2m${cleanStream(text)}\u001b[22m\n`);
  else out(`${text}\n`);
}

/** The owner's message of a conversation read back: as the transcript shows one sent now, whole. */
function ownerLine(text: string): void {
  if (activeInk) { activeInk.owner(text, true); return; }
  blockLines(ownerRows(text, plainPaint()));
}

/** How the plain prompt draws the transcript's blocks: the terminal's width, colours on a terminal. */
function plainPaint(): { width: number; colors: boolean } {
  const w = wrapWidth();
  return { width: Number.isFinite(w) ? w : 10_000, colors: !process.env.NO_COLOR && !!process.stdout.isTTY };
}

/** Rows of a block of the transcript (a message, a reply, a tool call), a blank row before them. */
function blockLines(rows: readonly string[]): void {
  if (activeInk) { activeInk.block(rows); return; }
  if (!rows.length) return;
  if (plainPaint().colors) term(`\n${rows.join('\n')}\n`);
  else out(`\n${rows.join('\n')}\n`);
}

/**
 * The conversation of the session chat goes to, whole (conversationRows):
 * on entering an agent and on a new screen after a session switch. A rule
 * alone when the agent is not running or its runtime cannot read one back;
 * a line saying why when the read fails.
 */
async function showConversation(s: Session, prefetched?: ReturnType<typeof readConversationKept>): Promise<void> {
  const c = s.client;
  const title = sessionName(s);
  const width = wrapWidth();
  const rule = (conv: Parameters<typeof conversationRows>[0]): void => { for (const r of conversationRows(conv, { title, width, nowMs: Date.now() })) dimLine(r.text); };
  if (s.phase !== 'running' || !c?.sessionMessages) { rule(null); return; }
  const id = s.sessionId ?? 'owner-chat';
  activeInk?.status('loading the conversation…');
  let conv: Awaited<ReturnType<typeof readConversation>>;
  // The session's failed turns (0g-harness activity records), said where each
  // ended; none when they cannot be read.
  const failed = c.activities
    ? Promise.race([
      c.activities({ status: 'failed', limit: 200 }).then((list) => list
        .filter((a) => a.type === 'turn' && (a.session ?? 'owner-chat') === id && typeof a.error === 'string')
        .map((a) => ({ at: a.started_at ?? a.created_at, error: a.error as string })), () => []),
      new Promise<Array<{ at: number; error: string }>>((r) => setTimeout(() => r([]), 5000).unref()),
    ])
    : Promise.resolve([]);
  try {
    conv = await Promise.race([
      prefetched ?? readConversationKept(c, `${s.agentId}:${id}`, id),
      new Promise<never>((_, no) => setTimeout(() => no(new Error('the agent did not answer in time')), 20_000).unref()),
    ]);
  } catch (e) {
    rule(null);
    out(`(the conversation could not be read: ${(e as Error).message})\n`);
    return;
  } finally {
    activeInk?.status(null);
  }
  const paint = activeInk ? { width: activeInk.rowWidth(), colors: !process.env.NO_COLOR } : plainPaint();
  for (const r of conversationRows(conv, { title, width, nowMs: Date.now(), failed: await failed })) {
    if (r.kind === 'rule' || r.kind === 'note') dimLine(r.text);
    else if (r.kind === 'owner') ownerLine(r.text);
    else if (r.kind === 'tool') blockLines(toolRows(r.call ?? {}, paint));
    else if (r.kind === 'failed') blockLines(failedRows(r.text, paint));
    else blockLines(replyRows(r.text, paint));
  }
}

/** The agent's card read again: its balances and the container's last warning (each left as it was when its read fails). */
async function operatorOf(s: Pick<Session, 'ag' | 'sealId' | 'operator'>): Promise<string | null> {
  if (s.operator !== undefined) return s.operator;
  try {
    const st = await s.ag.agent.getOperator(s.sealId);
    s.operator = st.operator && st.operator.toLowerCase() !== st.owner.toLowerCase() ? st.operator : null;
  } catch {
    return null;
  }
  return s.operator;
}

async function operatorRuns(s: Session): Promise<boolean> {
  const op = await operatorOf(s);
  if (!op) return false;
  out(`agent ${s.agentId}'s sandbox is run and paid for by its operator ${op}: they start, stop and recreate it. Your settings and credentials stay yours; to run it yourself again, revoke the operator\n`);
  return true;
}

/**
 * Whether the agent's own wallet pays for its saves. The row says how its card
 * stands, not whether its data has moved: that is asked where the answer
 * matters (a low wallet, /balance, no card), once for each state and phase, and
 * not again once it has, as the data never goes back. Exported for the tests.
 */
export async function noteWhoPaysSaves(s: Pick<Session, 'ag' | 'sealId' | 'phase' | 'card' | 'dataMoved'>, storage: { state: string } | null, always = false): Promise<void> {
  const card = (s.card ??= {});
  const at = `${storage?.state} ${s.phase}`;
  const low = card.gasWei != null && card.gasWei < LOW_GAS_WEI;
  if (storage && storage.state !== 'active' && (always || low || whereDecides(storage.state)) && !s.dataMoved?.needed && s.dataMoved?.at !== at) {
    const needed = await dataMovedOf(s.ag, s.sealId);
    if (needed !== null) s.dataMoved = { at, needed };
  }
  const known = s.dataMoved?.needed || s.dataMoved?.at === at ? s.dataMoved?.needed : null;
  card.walletPaysSaves = walletPaysSaves(storage, known);
}

/** Exported for the tests. */
export async function readCard(s: Pick<Session, 'ag' | 'agentId' | 'sealId' | 'phase' | 'card' | 'dataMoved' | 'operator' | 'payFrom' | 'payer'>, whoPays = false): Promise<void> {
  if (!/^\d+$/.test(s.agentId)) return;
  const [rc, mine] = await Promise.all([
    s.ag.agent.runtimeCosts(BigInt(s.agentId)).catch(() => null),
    s.ag.agent.listMyDeployments().then((rs) => { noteRunning(rs); return rs.find((r) => r.sealId === s.sealId) ?? null; }).catch(() => undefined),
    operatorOf(s),
  ]);
  const card = (s.card ??= {});
  const avail = rc ? await availableBalance(s.ag) : null;
  if (rc) { card.gasWei = rc.sealGasWei; card.prepaidWei = rc.prepaidBalanceWei; card.availableWei = avail; card.runwayMin = accountRunway(rc, undefined, avail); }
  if (mine !== undefined) { card.warning = mine ? warningOf(mine.containerStatus, s.agentId) : null; card.warningAt = mine?.containerStatus?.at; card.storage = mine ? mine.storage : null; }
  if (mine !== undefined && mine) { card.lastRefused = mine.lastRefused; }
  if (mine !== undefined && mine) {
    s.payFrom = mine.payFrom ?? null;
    s.payer = mine.placement?.payer ?? null;
    card.hourlyMicros = mine.placement?.hourlyMicros ?? null;
    card.stoppedHourlyMicros = mine.placement?.stoppedHourlyMicros ?? null;
    card.payer = mine.placement?.payer ?? null;
    await noteWhoPaysSaves(s, mine.storage, whoPays);
  }
}

/** The card in the transcript, where no view pins it (the plain prompt): one line, and what needs the owner. */
function printCardPlain(s: Session): void {
  const v = agentCardView({ agentId: s.agentId, phase: s.phase, failure: s.failure, stale: s.stale, card: s.card, operator: s.operator, payFrom: s.payFrom });
  out(`● ${v.title} · ${v.status} · ${v.money}\n`);
  for (const a of v.alerts) out(`⚠ ${a}\n`);
}

/** The main conversation, asked for before the session's screen is there to show it. */
function conversationAhead(s: Session): ReturnType<typeof readConversationKept> | undefined {
  if (!s.client?.sessionMessages) return undefined;
  const reading = readConversationKept(s.client, `${s.agentId}:owner-chat`, 'owner-chat');
  reading.catch(() => undefined);
  return reading;
}

/** A session switch: a new screen with that session's conversation (and, at the plain prompt, the agent's card under it). */
async function sessionScreen(s: Session, note?: string, conv?: ReturnType<typeof readConversationKept>): Promise<void> {
  newScreen();
  await showConversation(s, conv);
  if (note) out(`${note}\n`);
  if (!activeInk) printCardPlain(s);
}

/** The width the shell wraps to on a terminal (its own less one); unbounded
 *  otherwise (textfit.termWidth, shared with the one-shot commands). */
const wrapWidth = (): number => termWidth() ?? Infinity;

/**
 * A help text written for 80 columns (`  /cmd …` with its description from
 * column 26, further lines of it indented to there) in rows of at most
 * `width` columns: each description joined back into one and wrapped once,
 * its further rows under the description column; at a width too narrow for
 * that, the description goes under the command. Other lines as they are.
 * Exported for the tests.
 */
export function helpRows(text: string, width: number): string[] {
  if (!Number.isFinite(width)) return text.split('\n');
  const COL = 26;
  const entries: Array<{ head: string; desc: string } | string> = [];
  for (const l of text.split('\n')) {
    const last = entries[entries.length - 1];
    if (/^ {26}\S/.test(l) && last && typeof last !== 'string') { last.desc += ` ${l.trim()}`; continue; }
    if (/^ {2}\S/.test(l) && l.length > COL && / $/.test(l.slice(0, COL)) && /^\S/.test(l.slice(COL))) {
      entries.push({ head: l.slice(0, COL), desc: l.slice(COL).trim() });
      continue;
    }
    entries.push(l);
  }
  const rows: string[] = [];
  for (const e of entries) {
    if (typeof e === 'string') { rows.push(...wrapProse(e, width)); continue; }
    if (width - COL >= 24) {
      wrapProse(e.desc, width - COL).forEach((r, i) => rows.push(`${i ? ' '.repeat(COL) : e.head}${r}`));
    } else {
      rows.push(e.head.trimEnd());
      for (const r of wrapProse(e.desc, width - 4)) rows.push(`    ${r}`);
    }
  }
  return rows;
}

/** `/settings`' way to change them: the items after "change with:", in rows
 *  of at most `width` columns, further rows under the first item. Exported for the tests. */
export function changeWith(items: readonly string[], width: number): string[] {
  const head = '  change with: ';
  const rows: string[] = [];
  let row = '';
  for (const it of items) {
    const next = row ? `${row} · ${it}` : it;
    if (row && head.length + textCols(next) > width) { rows.push(row); row = it; } else row = next;
  }
  if (row) rows.push(row);
  return rows.map((r, i) => `${i ? ' '.repeat(head.length) : head}${r}`);
}

/** On a terminal, text broken between words at its width (wrapProse); as it
 *  is when the output is piped or captured. */
function termWrap(s: string): string {
  if (!process.stdout.isTTY || outRedirect || activeInk) return s; // the framed view wraps to its own, narrower rows
  return wrapText(s, Math.max(20, (process.stdout.columns || 80) - 1));
}

interface Session {
  /** What the last failed turn's error pointed at (null after a turn that did not fail). */
  lastFailKind?: FailureKind | null;
  ag: AgenticID;
  attestorUrl: string;
  sealId: `0x${string}`;
  agentId: string;
  agentSeal?: `0x${string}`; // for /topup; from deploy//hello, else read from chain on demand
  /** Asked for as the agent was connected ({@link conversationAhead}): what its screen opens with. */
  conversation?: ReturnType<typeof readConversationKept>;
  operator?: string | null;
  payFrom?: '0g-account' | 'deposit' | null;
  payer?: `0x${string}` | null;
  /** Needed by /reset (which image) and the chat model selector. Not exposed
   *  by the attestor post-mint, so it is PICKED by the user when first
   *  needed (deploy knows it; use/attach does not). */
  framework?: string;
  phase: string;
  // Connection half — absent until the agent is running (`use` enters the
  // session in ANY phase; /start and /reset fill these in on success).
  url?: string;
  sandboxId?: string;
  client?: AgentClient;
  /** Tasks started from THIS session on the responses transport (newest
   *  last): lets /tasks list them and /result re-attach after a drop. The
   *  agent itself keeps the authoritative ring; this is just the ids. */
  tasks?: Array<{ id: string; prompt: string; at: number; session?: string }>;
  /** The reasoning level each message of this session carries, for runtimes
   *  that take one per message. On 0g-harness 0.2.1 or later (`features().turn_effort`)
   *  /think sets it on its own: the session's level, the saved one unchanged.
   *  Elsewhere it is an echo of the level /think last wrote to the settings
   *  document (prime takes it per message too), set only after that write
   *  landed. LEGACY(framework-migration): the prime mention. */
  thinking?: 'low' | 'high' | 'max';
  /** Task id of the chat turn currently in flight (responses transport). */
  currentTask?: string | null;
  /** Files and images `/attach` staged for the next message. */
  attached?: Staged[];
  /** The owner session chat goes to (0g-harness `/sessions`); absent = the
   *  default `owner-chat`. */
  sessionId?: string;
  sessionTitle?: string;
  /** The session's prompt and the turn on screen (sessionRepl). */
  screen?: SessionScreen;
  /** Why the container failed, when its last stage did (refreshSession). */
  failure?: string;
  /** The last refresh could not reach the attestor. */
  stale?: boolean;
  /** The agent's card besides its phase (agentCardView): balances, the container's last warning. */
  card?: AgentCardData;
  /** Whether the agent's data has moved to the storage a card pays, and with which card and phase that was read. */
  dataMoved?: { at: string; needed: boolean };
  /** The agent's pixel avatar, for the entry card at the plain prompt. */
  avatar?: string[] | null;
}

/** What a session's turns need from its prompt. */
interface SessionScreen {
  /** The prompt's text (no leading newline); busy: a turn runs. */
  prompt(busy: boolean): string;
  /** The turn on screen, told when what the prompt counts changes. */
  turn: TurnView | null;
  /** A turn ran since the prompt was last up. */
  turnRan: boolean;
  /** A turn was interrupted: what was queued during it comes back to be
   *  edited; what to say about it ('' when nothing was queued). */
  interrupted?: (extra?: readonly string[]) => string;
}

/** What the session prompt counts: notices waiting to be shown, new files, the tasks' questions waiting on the owner. */
export interface PromptCounts { notices: number; files: number; asks?: number; done?: number }

/** The prompt's status: ` · 1 question for you (/answer) · 2 notices · 1 new file`, nothing for zeros. */
export function promptStatus(c: PromptCounts): string {
  const parts: string[] = [];
  if ((c.asks ?? 0) > 0) parts.push(`${c.asks} question${c.asks === 1 ? '' : 's'} for you (/answer)`);
  if ((c.done ?? 0) > 0) parts.push(`${c.done} task${c.done === 1 ? '' : 's'} finished (/tasks)`);
  if (c.notices > 0) parts.push(`${c.notices} notice${c.notices === 1 ? '' : 's'}`);
  if (c.files > 0) parts.push(`${c.files} new file${c.files === 1 ? '' : 's'}`);
  return parts.map((p) => ` · ${p}`).join('');
}

/** The session prompt without its leading newline, e.g.
 *  `agent 625 (replying, Esc stops) · 1 notice › `. busy: a turn runs. */
export function sessionPromptText(agentId: string, label: string, busy: boolean, c: PromptCounts): string {
  return `agent ${agentId}${label}${busy ? ' (replying, Esc stops)' : ''}${promptStatus(c)} › `;
}

/** An entry in one line: its first line and how many follow. */
function oneLine(text: string): string {
  const lines = text.split('\n');
  return lines.length > 1 ? `${lines[0]} (+${lines.length - 1} line${lines.length === 2 ? '' : 's'})` : lines[0];
}

/** A message of many lines as it is echoed back: its first lines and how many more. Exported for the tests. */
export function collapsed(text: string, keep = 8): string {
  const lines = text.split('\n');
  if (lines.length <= keep + 2) return text;
  return [...lines.slice(0, keep), `… (+${lines.length - keep} more lines)`].join('\n');
}

/** A word that names a path rather than a command: a second `/` in it, or a
 *  file extension. Exported for the tests. */
export function looksLikePath(word: string): boolean {
  return word.indexOf('/', 1) > 0 || /\.[A-Za-z0-9]{1,5}$/.test(word);
}

/** The live prompt's lines for what the owner sent during a turn: inserted
 *  into it with Enter and waiting for the agent to read it, and what waits
 *  for the next turn (Tab, or a command). Exported for the tests. */
export function turnNotes(steered: readonly string[], queued: ReadonlyArray<{ text: string }>): string[] {
  // A dragged file by its name (`[image: cat.png]`), not its path.
  return [...steered.map((t) => `waiting for the agent: ${oneLine(droppedShown(t))}`), ...queued.map((e) => `next turn: ${oneLine(droppedShown(e.text))}`)];
}

/**
 * Whether a command typed while a turn runs only reads, and so runs at once
 * (its output above the prompt) rather than when the turn ends: it neither
 * touches the running turn nor asks anything. Exported for the tests.
 */
export function readOnlyCommand(line: string): boolean {
  const [cmd, ...rest] = line.trim().split(/\s+/);
  const arg = rest.join(' ');
  switch (cmd) {
    case '/help': return true;
    case '/activities': case '/schedules': case '/balance': case '/think': return !arg;
    case '/hello': return !arg || arg === 'full';
    case '/inbox': case '/notices': return !arg || arg === 'all';
    case '/files': return !arg || arg === 'inbox' || arg === 'outbox';
    case '/sessions': return !arg || arg === 'list';
    case '/tasks': return !arg || arg === 'list' || arg === 'all' || /^show \S+$/.test(arg);
    case '/proposals': return !arg || arg === 'list' || /^show \S+$/.test(arg);
    case '/agentlog': case '/startuplog': case '/signatures': return !arg || /^\d+$/.test(arg);
    case '/settings': return !arg || arg === 'versions';
    case '/merge': return arg === 'status';
    case '/steps': case '/output': return true;
    default: return false;
  }
}

/** A turn the agent runs for messages the owner inserted into another one:
 *  ones it finished before reading (`unread`), or one it took as a new
 *  message as nothing was running (`idle`). One turn may answer several. */
export interface FollowUp {
  id: string; texts: string[]; why: 'unread' | 'idle';
  /** idle: why the agent took it as a new message (its steer reason). */
  reason?: string;
  /** unread: the turn it went into failed before the agent read it. */
  failed?: boolean;
}

/** Messages inserted into one running turn (0g-harness steering). */
interface Steering {
  /** Inserted and not read yet, as typed: shown until the agent reads them. */
  texts: string[];
  /** Insert an entry into the turn. */
  take(e: Entry): void;
  /** The agent read the oldest one: its text. */
  read(): string | undefined;
  /** The turn ended: the ones it did not read go to the follow-ups. */
  settle(after: FollowUp[], failed?: boolean): Promise<void>;
  /** Taken as a new message (no owner turn to go into): waits for its turn. */
  next: string[];
  /** ↑ on these: the newest back to the box, by cancelling the agent's copy. */
  held: { count(): number; takeBack(): boolean };
  /** The turn was cancelled (Esc): what became of the ones not read
   *  ({@link stoppedSteers}); turns they opened go to `after`. */
  stop(after: FollowUp[]): Promise<StoppedSteers>;
}

/** The inserted messages not read when Esc cancelled their turn, by what
 *  the agent says became of each. */
export interface StoppedSteers {
  /** Dropped with the turn: back to the box. */
  back: string[];
  /** Read after all, before the stop. */
  read: string[];
  /** Still held by the agent (an older 0g-harness keeps them pending and
   *  gives them to its next turn), or not known: not put back, so they are
   *  not sent twice. */
  kept: string[];
  /** Answered in a turn of their own, which the stop cancels too: back to
   *  the box with that turn's other texts. */
  turns: Array<{ turn: string; text: string }>;
}

/** Sort the inserted messages not read at a cancel by their steer states,
 *  read after the cancel (`null`: not known). A dropped one comes back as the
 *  agent sends it back (`text`, 0g-harness #12 on), else as it was typed.
 *  Exported for the tests. */
export function stoppedSteers(left: ReadonlyArray<{ text: string; turn?: string }>, states: ReadonlyArray<SteerState | null>): StoppedSteers {
  const r: StoppedSteers = { back: [], read: [], kept: [], turns: [] };
  left.forEach((u, i) => {
    const st = states[i] ?? null;
    if (st?.state === 'dropped') {
      const own = typeof st.text === 'string' ? st.text.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '') : '';
      r.back.push(own.trim() ? own : u.text);
      return;
    }
    const turn = steerFollowUp(u.turn, st);
    if (turn) r.turns.push({ turn, text: u.text });
    else if (st?.state === 'merged') r.read.push(u.text);
    else r.kept.push(u.text);
  });
  return r;
}

/** The line for inserted messages the agent may still read (an older
 *  0g-harness keeps them for its next turn): not put back. Exported for the tests. */
export function keptNote(kept: readonly string[]): string {
  if (!kept.length) return '';
  const n = kept.length;
  const head = `(not put back — the agent may still read ${n === 1 ? 'this' : `these ${n}`} in its next turn)`;
  return [head, ...kept.map((t) => `↳ ${oneLine(t)}`)].join('\n');
}

/**
 * Which turn answers a message inserted into turn `inserted` and not read
 * there, from its steer state: the turn it opened (`turn`), or the one it
 * joined when the agent answers several in one follow-up (`merged` into a
 * turn other than the one it went into). null: read where it went, dropped,
 * or not known yet. Exported for the tests.
 */
export function steerFollowUp(inserted: string | undefined, st: SteerState | null): string | null {
  if (!st) return null;
  if (st.state === 'turn') return st.turn || null;
  if (st.state === 'merged' && st.turn && inserted && st.turn !== inserted) return st.turn;
  return null;
}

/** Add `text` to the follow-up turn `id`, or start it: several inserted
 *  messages the agent answers in one turn are followed once. Exported for the tests. */
export function addFollowUp(list: FollowUp[], id: string, text: string, why: FollowUp['why'], more: { reason?: string; failed?: boolean } = {}): void {
  const f = list.find((x) => x.id === id);
  if (f) f.texts.push(text);
  else list.push({ id, texts: [text], why, ...(more.reason ? { reason: more.reason } : {}), ...(more.failed ? { failed: true } : {}) });
}

/** What the shell says before it follows a follow-up turn, in the owner's
 *  words; an id only where a command takes it. Exported for the tests. */
export function followUpNote(f: FollowUp, canFollow: boolean): string {
  const n = f.texts.length;
  let note = '';
  if (f.why === 'unread') {
    const what = f.failed ? 'the turn failed before the agent read' : 'the agent finished before reading';
    note = n > 1 ? `${what} ${n} of your messages — they go next, together` : `${what} this — it goes next`;
  } else if (/agent'?s own/i.test(f.reason ?? '')) {
    note = 'the agent was busy with its own work — this goes next';
  } else if (/no turn/i.test(f.reason ?? '')) {
    note = "the agent wasn't working on anything — sent as a new message";
  } else {
    note = 'sent as a new message';
  }
  if (!canFollow) note = `${note ? `${note}; ` : ''}/result ${f.id} shows the answer`;
  return note ? `(${note})` : '';
}

/** What a failed turn's error points at: the model service (5xx, the
 *  provider's own error), an overloaded model (429), the agent's model
 *  settings (unknown model, a key, a bad request), or none of these. */
export type FailureKind = 'service' | 'overloaded' | 'config' | 'other';

/** The HTTP status in a model error, where the text names one: at its
 *  start, after `HTTP`/`status`/`upstream`/`code`, or after a colon. */
function failureStatus(msg: string): number | null {
  const m = /(?:^|\bhttp\s*|\bstatus(?:\s*code)?\s*[:=]?\s*|\bupstream\s+|\bcode\s*[:=]\s*|:\s*)\(?([1-5]\d\d)\b/i.exec(msg);
  return m ? Number(m[1]) : null;
}

/** Sort a failed turn's error (the agent's text for it) by what it points
 *  at. Exported for the tests. */
export function failureKind(message: string): FailureKind {
  const msg = message.replace(/^chat:\s*/, '');
  const low = msg.toLowerCase();
  const status = failureStatus(msg);
  if (/overload|rate[ _-]?limit|too many requests/.test(low) || status === 429 || status === 529) return 'overloaded';
  if (/provider_error|bad gateway|service unavailable|gateway time-?out|internal server error/.test(low) || (status !== null && status >= 500)) return 'service';
  if (/unknown model|model[ _]not[ _]found|no such model|model .*not (?:supported|available)|invalid[ _]api[ _]key|api key|unauthori[sz]ed|authenticat|forbidden|permission|invalid_request|bad request/.test(low)
    || (status !== null && [400, 401, 402, 403, 404, 422].includes(status))) return 'config';
  return 'other';
}

/** A model error's own words: the message inside a JSON body, without the JSON. */
function failureWords(message: string): string {
  const msg = message.replace(/^chat:\s*/, '').trim();
  const at = msg.indexOf('{');
  if (at < 0) return msg;
  try {
    const j = JSON.parse(msg.slice(at)) as { error?: { message?: unknown } | string; message?: unknown };
    const inner = typeof j.error === 'string' ? j.error : typeof j.error?.message === 'string' ? j.error.message : typeof j.message === 'string' ? j.message : '';
    if (inner) return `${msg.slice(0, at).trim()} ${inner}`.trim();
  } catch { /* not JSON to the end: as it is */ }
  return msg;
}

/** The line for a failed turn, by what its error points at. `model`: the
 *  agent's model and provider, when known; `repeated`: the turn before
 *  failed the same way. Exported for the tests. */
export function failureText(message: string, opts: { model?: string; provider?: string; repeated?: boolean } = {}): string {
  const kind = failureKind(message);
  if (kind === 'service') {
    const which = opts.model ? ` (${opts.model}${opts.provider ? ` via ${opts.provider}` : ''})` : '';
    return `the model service failed${which} — try again in a moment`;
  }
  if (kind === 'overloaded') return 'the model is overloaded — try again shortly';
  const base = `(chat failed: ${cleanCell(failureWords(message))}) — /agentlog has the agent's full error`;
  return kind === 'config' && opts.repeated ? `${base}; failing again the same way usually means the model or settings just set — /settings shows them` : base;
}

/** A turn that ended without text because the model's output budget ran out. */
export const NO_ANSWER_MAX_TOKENS = "no answer: the model's thinking used the whole output budget — ask again or /think high";

/** The line for a turn that ended with no text (`err`, when given, says
 *  so) because it ran out of output budget: its activity record (0g-harness)
 *  says `max-tokens`. null for anything else. Exported for the tests. */
export async function emptyTurnText(client: AgentClient | undefined, id: string | null | undefined, err?: unknown): Promise<string | null> {
  if (!client?.activity || !id) return null;
  if (err !== undefined && !/without any output/.test((err as Error)?.message ?? '')) return null;
  const t = await client.activity(id).catch(() => null);
  return t?.detail === 'max-tokens' ? NO_ANSWER_MAX_TOKENS : null;
}

/** Whether a turn keeps the prompt on screen: on a terminal, unless
 *  AGENTDNA_LIVE_PROMPT=off. */
function livePromptOn(): boolean {
  return !!activeRl?.terminal && process.env.TERM !== 'dumb' && !/^(0|off|false|no)$/i.test(process.env.AGENTDNA_LIVE_PROMPT ?? '');
}

/** A turn's output: under a live prompt on a terminal, else written as it
 *  comes. `steered`: what went into this turn and was not read yet. */
function openTurn(s: Session, steered: () => readonly string[] = () => [], steers = false, next: () => readonly string[] = () => []): TurnView {
  const screen = s.screen;
  if (screen) screen.turnRan = true;
  const a = activeAsk;
  // Tab on a command during the turn completes it (livePrompt.ts tab).
  const input: LiveInput = {
    drafting: () => a?.drafting?.() ?? [],
    queued: () => a?.queued?.() ?? [],
    recall: () => a?.recall?.() ?? false,
    held: () => a?.held?.count() ?? 0,
    queueEdit: () => a?.queueEdit?.() ?? false,
    complete: shellComplete,
  };
  const view = activeInk ? activeInk.turn({ steered, steers, next }) : livePromptOn() && activeRl
    ? new LiveTurn(activeRl, process.stdout, input, (): LiveState => ({
        prompt: screen?.prompt(true) ?? sessionPromptText(s.agentId, sessionLabel(s), true, { notices: 0, files: 0 }),
        notes: turnNotes(steered(), [...(activeAsk?.queued?.() ?? []), ...next().map((text) => ({ text }))]),
      }))
    : new PlainTurn(term);
  if (screen) {
    screen.turn = view;
    // An ended turn is no longer on screen: a notice that cannot wait goes
    // above the prompt, or waits for it, not into the old turn.
    const end = view.end.bind(view);
    view.end = (): void => {
      end();
      if (screen.turn === view) screen.turn = null;
    };
  }
  return view;
}

/** The session the prompt names, when chat goes to one other than owner-chat. */
function sessionLabel(s: Session): string {
  if (!s.sessionId) return '';
  const title = s.sessionTitle ? cleanCell(s.sessionTitle) : '';
  const t = title ? (title.length > 24 ? `${title.slice(0, 23)}…` : title) : s.sessionId.slice(0, 13);
  return ` [${t}]`;
}

/** A writer that puts `agent> ` before the turn's first text, not before
 *  it: a status line may come first, and a turn with no text shows none. */
/** Exported for the tests. */
export function sayer(view: TurnView): (text: string) => void {
  // The Ink view draws the reply itself (Markdown after `⏺ `, marked again after lines between).
  if (view.reply) return (text) => { if (text) view.reply!(text); };
  let said = false;
  let seen = 0;
  return (text) => {
    if (!text) return;
    const b = view.breaks ?? 0;
    // Lines came between (a message read, a command's output): what the
    // agent writes next is marked as its own again, on a line of its own.
    if (said && b !== seen) {
      const t = text.replace(/^\n+/, '');
      if (!t) return;
      seen = b;
      view.write(`agent> ${t}`);
      return;
    }
    if (!said) { view.write('agent> '); said = true; seen = b; }
    view.write(text);
  };
}

const TOOL_TEXT: Record<string, string> = {
  bash: 'running a command',
  bash_persistent: 'running a command',
  pwsh: 'running a command',
  terminal: 'running a command',
  web_search: 'searching the web',
  web_fetch: 'reading a web page',
  read: 'reading a file',
  read_image: 'looking at an image',
  write: 'writing a file',
  edit: 'editing a file',
  subagent: 'asking a subagent',
  list_subagent_models: 'checking subagent models',
  job_output: 'checking a background job',
  job_list: 'checking background jobs',
};

/**
 * A turn's output tokens while it runs: its steps (0g-harness `/steps`) read
 * every 5 s once its id is known, the sum said to `say` (`↓ 10.9k tokens`).
 * Nothing on a runtime without steps; a failed read keeps the last figure.
 */
function tokenMeter(client: AgentClient | undefined, say: (text: string) => void): { start(id: string): void; stop(): void } {
  let timer: ReturnType<typeof setInterval> | null = null;
  let busy = false;
  return {
    start(id: string): void {
      if (timer || !client?.activitySteps || !process.stdout.isTTY) return;
      const read = (): void => {
        if (busy) return;
        busy = true;
        client.activitySteps!(id, { maxChars: 1 })
          .then((t) => { const n = stepTokens(t.steps ?? []); if (n > 0) say(tokensText(n)); }, () => undefined)
          .finally(() => { busy = false; });
      };
      timer = setInterval(read, 5000);
      timer.unref?.();
    },
    stop(): void { if (timer) clearInterval(timer); timer = null; },
  };
}

/** What the status row says for an activity: the turn's word while the model thinks or writes, else what it does. */
function statusWord(doing: string, word: string): string {
  return doing === 'thinking' || doing === 'writing' || doing === 'replying' ? word : doing;
}

/** What the agent is doing, in plain words, from an activity label as the
 *  frameworks report it ("tool/call bash", "tool_execution_start — bash",
 *  "tool/result", "thinking"). */
export function activityText(label: string): string {
  const l = label.trim();
  if (!l || /^thinking/i.test(l)) return 'thinking';
  const tool = /^tool\/call\s+(\S+)/.exec(l)?.[1]
    ?? /tool_execution_start\s*[—-]\s*(\S+)/.exec(l)?.[1]
    ?? (/^bash_command_start/.test(l) ? 'bash' : undefined);
  if (tool) return TOOL_TEXT[tool] ?? (/^memory|remember/i.test(tool) ? 'updating its memory' : `using ${tool}`);
  if (/subagent|rlm_child/i.test(l)) return 'asking a subagent';
  // A tool returned: the model reads its result next.
  if (/^tool\/result\b|tool_execution_end|bash_command_end/.test(l)) return 'thinking';
  return 'working';
}

/** Characters of a tool call's target in the live status line. */
export const LIVE_TARGET_MAX = 60;

/** The note for what a turn asked for and the agent did not apply (`harness.ignored`), or ''. */
export function ignoredText(n: ChatNotice): string {
  const e = Object.entries(n.ignored ?? {});
  if (!e.length) return '';
  const what = (k: string) => (k === 'reasoning_effort' ? 'thinking level' : k);
  return `\n(${e.map(([k, v]) => `${cleanCell(what(k))} not applied: ${cleanCell(v)}`).join('; ')})\n`;
}

/** {@link activityText}, with what a tool call works on where the agent says it
 *  (0g-harness `features.steps`): "running a command: npm test". */
export function liveActivityText(label: string, detail?: AgentActivityDetail): string {
  const base = activityText(label);
  const target = /^tool\/call\b/.test(label.trim()) ? toolTarget(detail?.tool, detail?.arguments?.text) : '';
  // Short enough that the status line keeps its timer and stop hint.
  const shown = target.length > LIVE_TARGET_MAX ? `${target.slice(0, LIVE_TARGET_MAX - 1)}…` : target;
  return shown ? `${base}: ${shown}` : base;
}

/** What {@link activityText}'s words become once done: one, and several ({n}). */
const TOOL_DONE: Record<string, [string, string]> = {
  'running a command': ['ran a command', 'ran {n} commands'],
  'searching the web': ['searched the web', 'searched the web {n} times'],
  'reading a web page': ['read a web page', 'read {n} web pages'],
  'reading a file': ['read a file', 'read {n} files'],
  'looking at an image': ['looked at an image', 'looked at {n} images'],
  'writing a file': ['wrote a file', 'wrote {n} files'],
  'editing a file': ['edited a file', 'edited {n} files'],
  'asking a subagent': ['asked a subagent', 'asked {n} subagents'],
  'checking subagent models': ['checked the subagent models', 'checked the subagent models {n} times'],
  'checking a background job': ['checked a background job', 'checked background jobs {n} times'],
  'checking background jobs': ['checked the background jobs', 'checked the background jobs {n} times'],
  'updating its memory': ['updated its memory', 'updated its memory {n} times'],
};

/**
 * One run of the agent's tool calls in plain words, as the Ink view's
 * transcript shows it: "ran 3 commands, read a file". Only the calls count
 * (a tool's result, thinking and the like do not); '' when there were none.
 */
export function activitySummary(labels: readonly string[]): string {
  const n = new Map<string, number>();
  for (const label of labels) {
    const l = label.trim();
    if (!/^tool\/call\s+\S/.test(l) && !/tool_execution_start\s*[—-]\s*\S/.test(l)) continue;
    const what = activityText(l);
    n.set(what, (n.get(what) ?? 0) + 1);
  }
  return [...n].map(([what, k]) => {
    const done = TOOL_DONE[what];
    if (done) return k === 1 ? done[0] : done[1].replace('{n}', String(k));
    const used = /^using (.+)$/.exec(what)?.[1];
    if (used) return k === 1 ? `used ${used}` : `used ${used} ${k} times`;
    return k === 1 ? what : `${what} (${k} times)`;
  }).join(', ');
}

/** The line for a failed turn (failureText) with the agent's model named
 *  where the model service failed; remembers the kind, so a config error
 *  says what usually causes it only when it comes again. */
async function turnFailureText(s: Session, message: string): Promise<string> {
  const kind = failureKind(message);
  let named: { model?: string; provider?: string } = {};
  if (kind === 'service') {
    const doc = await Promise.race([
      s.ag.agent.getSettings(s.sealId).then((d) => d.settings, () => null),
      new Promise<null>((r) => setTimeout(() => r(null), 2000)),
    ]);
    if (typeof doc?.model === 'string' && doc.model) named = { model: cleanCell(doc.model), ...(typeof doc.provider === 'string' && doc.provider ? { provider: cleanCell(doc.provider) } : {}) };
  }
  const text = failureText(message, { ...named, repeated: s.lastFailKind === kind });
  s.lastFailKind = kind;
  return text;
}

/**
 * One chat turn in a non-default owner session (0g-harness `/sessions`): the
 * message is the session's next turn, followed live; Esc stops it. Files
 * staged with /attach are uploaded and named in the text; images go only to
 * owner-chat.
 */
async function chatInSession(s: Session, line: string, irq: Interrupt, busy?: (view: TurnView) => (e: Entry) => boolean): Promise<void> {
  const client = s.client!;
  let sent = line;
  if (s.attached?.length) {
    if (s.attached.some((a) => !!a.image)) { out('images go with messages to the main session only — /sessions main, or /attach clear\n'); return; }
    try {
      ({ text: sent } = await prepareAttachments(s.attached, line, client, (a) => out(`uploaded ${cleanCell(a.name)}\n`)));
    } catch (e) {
      out(`not sent: ${cleanCell((e as Error).message)} — the attachments stay staged (/attach lists them)\n`);
      return;
    }
    s.attached = [];
  }
  const sid = s.sessionId!;
  const r = await client.promptSession!(sid, sent, s.thinking ? { thinking: s.thinking } : {});
  // Its id, for /result and /cancel in this session.
  (s.tasks ??= []).push({ id: r.id, prompt: line.slice(0, 60), at: Date.now(), session: sid });
  const ac = new AbortController();
  irq.streaming = ac;
  // What is typed meanwhile waits for the next turn; a command that only
  // reads runs at once (`busy`, the session's busyEntries).
  const view = openTurn(s);
  if (busy) activeAsk?.whileBusy?.(busy(view));
  const say = sayer(view);
  let reply = '';
  // What the agent does, on the status line (as in owner-chat): a spinner,
  // its last activity, the seconds since the message went.
  const t0 = Date.now();
  const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
  let spin = 0;
  let doing: string | null = 'replying';
  const word = view.word ?? pickTurnWord();
  let tokens = '';
  const meter = tokenMeter(client, (t) => { tokens = t; view.tokens?.(t); paint(); });
  meter.start(r.id);
  const paint = (): void => {
    if (!doing) return;
    spin = (spin + 1) % SPIN.length;
    view.status(`${SPIN[spin]} ${statusWord(doing, word)}… (${elapsedText(Date.now() - t0)}${tokens ? ` · ${tokens}` : ''}${view.stopHint ?? (view.live ? '' : ' · esc to interrupt')})`);
  };
  const ticker = process.stdout.isTTY ? setInterval(paint, 1000) : null;
  const onActivity = process.stdout.isTTY
    ? (label: string, detail?: AgentActivityDetail): void => {
        if (label.startsWith('turn/end')) { doing = null; view.status(null); return; }
        view.activity?.(label, detail);
        onBrowserHandoff(detail, s.url, (t) => view.note(t), undefined, undefined, { turn: r.id, full: fullResults(client, r.id) });
        doing = cleanCell(liveActivityText(label, detail));
        paint();
      }
    : undefined;
  try {
    for await (const d of client.followTask!(r.id, { signal: ac.signal, ...(onActivity ? { onActivity } : {}), onNotice: (n) => { const t = ignoredText(n); if (t) view.note(t); } })) { reply += d; doing = null; view.status(null); say(d); }
    view.end();
    if (reply && !reply.endsWith('\n')) out('\n');
  } catch (e) {
    view.end();
    if (ac.signal.aborted && irq.detach) {
      irq.detach = false;
      out('\n(the turn carries on on the agent — its reply stays in this session)\n');
    } else if (ac.signal.aborted) {
      await client.cancelSession!(sid).catch(() => undefined);
      out('\n⏹ interrupted — the turn stopped\n');
      const back = s.screen?.interrupted?.();
      if (back) out(`${back}\n`);
    } else {
      const empty = await emptyTurnText(client, r.id, e);
      out(empty ? `\n${empty}\n` : `\n${await turnFailureText(s, (e as Error).message)}\n`);
    }
  } finally {
    if (ticker) clearInterval(ticker);
    meter.stop();
    view.end();
    irq.streaming = null;
    if (busy) activeAsk?.whileBusy?.(null);
  }
}

export const isTaskSession = (id: string | undefined): id is string => !!id && /^task-/.test(id);

export const LEAVES_TASK_VIEW = /^\/(?:sessions|answer|tasks|use|back|quit|exit)(?:\s|$)/;

export type WorkGroup = 'needs' | 'running' | 'finished' | 'session' | 'away';

export interface WorkRow { kind: 'task' | 'session'; id: string; group: WorkGroup; title: string; label: string; detail: string }

const GROUP_ORDER: WorkGroup[] = ['needs', 'running', 'finished', 'away', 'session'];

export const AWAY_SHOWN = 8;

export function workRows(o: { tasks: readonly HarnessTask[]; sessions: readonly AgentSession[]; running: ReadonlySet<string>; steps: ReadonlyMap<string, string>; here: string; now: number }): WorkRow[] {
  const ago = (sec?: number): string => (sec ? agoText(sec * 1000, o.now) : '');
  const rows: Array<WorkRow & { at: number }> = [];
  const putAway = (t: HarnessTask): boolean => t.state === 'archived' || (!!t.put_away && t.state !== 'working' && t.state !== 'queued');
  const away = o.tasks.filter(putAway).sort((a, b) => (b.updated_at ?? 0) - (a.updated_at ?? 0)).slice(0, AWAY_SHOWN);
  for (const t of away) {
    const title = cleanCell(t.title) || shortIds([cleanCell(t.id)])[0];
    rows.push({ kind: 'task', id: t.id, group: 'away', title, label: `▫ ${title}`, detail: ['put away · type to reopen', ago(t.updated_at)].filter(Boolean).join(' · '), at: t.updated_at ?? 0 });
  }
  for (const t of o.tasks) {
    if (putAway(t)) continue;
    const asks = (t.records ?? []).filter(waitsOnOwner);
    const report = [...(t.outcome ?? [])].reverse().find((r) => r.tool === 'report_complete');
    const head = (r?: HarnessTaskRecord): string => cleanCell(textArg(objArg(r?.arguments).headline));
    const group: WorkGroup = asks.length || t.state === 'needs-input' ? 'needs' : t.state === 'working' || t.state === 'queued' ? 'running' : 'finished';
    const what = group === 'needs' ? `asks: ${head(asks[0]) || 'needs you'}`
      : group === 'running' ? (o.steps.get(t.id) ? `${t.state === 'queued' ? 'queued' : 'working'} · ${o.steps.get(t.id)}` : t.state)
      : t.state === 'done' ? `done${head(report) ? ` · ${head(report)}` : ''}`
      : t.state === 'failed' ? `failed${t.reason ? ` · ${cleanCell(t.reason === 'interrupted' ? 'the agent restarted' : t.reason)}` : ''}`
      : 'stopped';
    const mark = group === 'needs' ? '◆' : group === 'running' ? '●' : t.state === 'done' ? '✓' : t.state === 'failed' ? '✗' : '·';
    const title = cleanCell(t.title) || shortIds([cleanCell(t.id)])[0];
    const brief = what.length > 56 ? `${what.slice(0, 55)}…` : what;
    rows.push({ kind: 'task', id: t.id, group, title, label: `${mark} ${title}`, detail: [brief, ago(t.updated_at)].filter(Boolean).join(' · '), at: t.updated_at ?? 0 });
  }
  for (const x of o.sessions) {
    if (isTaskSession(x.id)) continue;
    const busy = o.running.has(x.id);
    const name = x.id === 'owner-chat' ? MAIN_SESSION : sessionTitle(x);
    const what = busy ? `replying${o.steps.get(x.id) ? ` · ${o.steps.get(x.id)}` : ''}` : 'session';
    rows.push({ kind: 'session', id: x.id, group: busy ? 'running' : 'session', title: x.id === 'owner-chat' ? '' : cleanCell(x.title ?? ''), label: `${busy ? '●' : '○'} ${name}${x.id === o.here ? ' (here)' : ''}`, detail: [what, ago(x.updated_at)].filter(Boolean).join(' · '), at: x.updated_at ?? 0 });
  }
  return rows
    .sort((a, b) => GROUP_ORDER.indexOf(a.group) - GROUP_ORDER.indexOf(b.group) || (a.id === 'owner-chat' ? -1 : b.id === 'owner-chat' ? 1 : b.at - a.at))
    .map(({ at: _at, ...r }) => r);
}

export function workCounts(rows: readonly WorkRow[]): string {
  const n = (g: WorkGroup): number => rows.filter((r) => r.group === g).length;
  return [n('needs') ? `${n('needs')} need you` : '', n('running') ? `${n('running')} running` : '', n('finished') ? `${n('finished')} finished` : ''].filter(Boolean).join(' · ') || 'nothing running';
}


export function taskSessionRow(t: HarnessTask): AgentSession {
  return { id: t.id, kind: 'task', title: `${t.title || t.id} · ${t.state}`, state: t.state === 'working' ? 'running' : 'idle', created_at: t.created_at, updated_at: t.updated_at ?? t.created_at };
}

export function withTaskRows(list: readonly AgentSession[], tasks: readonly HarnessTask[]): AgentSession[] {
  return [...list.filter((x) => x.kind !== 'task'), ...tasks.filter((t) => t.state !== 'archived').map(taskSessionRow)];
}

async function sessionRows(c: AgentClient): Promise<AgentSession[]> {
  const [list, tasks] = await Promise.all([c.sessions!(), c.listTasks ? c.listTasks({ limit: 50 }).catch(() => [] as HarnessTask[]) : Promise.resolve([] as HarnessTask[])]);
  return withTaskRows(list, tasks);
}

export function deliveryText(r: { delivery: string; steer?: string }): string {
  return r.delivery === 'current-run' ? (r.steer ? 'read before its next model call' : 'its next turn')
    : r.delivery === 'next-run' ? 'waits for the next run (this one has reported)' : 'queued: it starts a run';
}

const pause = (ms: number, signal: AbortSignal): Promise<void> => new Promise((r) => {
  const t = setTimeout(r, ms);
  signal.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true });
});

async function openTaskTurn(c: AgentClient, id: string): Promise<string | null> {
  if (!c.activities) return null;
  const list = await c.activities({ status: 'in_progress', limit: 50 }).catch(() => [] as AgentActivityInfo[]);
  return list.find((a) => a.type === 'turn' && a.session === id)?.id ?? null;
}

async function followTaskTurn(s: Session, turn: string, ac: AbortController, busy?: (view: TurnView) => (e: Entry) => boolean, stepped?: (detail: AgentActivityDetail) => void): Promise<void> {
  const client = s.client!;
  const view = openTurn(s);
  if (busy) activeAsk?.whileBusy?.(busy(view));
  const say = sayer(view);
  let reply = '';
  const t0 = Date.now();
  const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
  let spin = 0;
  let doing: string | null = 'working';
  const word = view.word ?? pickTurnWord();
  const paint = (): void => {
    if (!doing) return;
    spin = (spin + 1) % SPIN.length;
    const steps = view.steps?.() ?? '';
    view.status(`${SPIN[spin]} ${statusWord(doing, word)}… (${elapsedText(Date.now() - t0)}${steps ? ` · ${steps}` : ''} · esc stops it)`);
  };
  const ticker = process.stdout.isTTY ? setInterval(paint, 1000) : null;
  const onActivity = process.stdout.isTTY
    ? (label: string, detail?: AgentActivityDetail): void => {
        if (label.startsWith('turn/end')) { doing = null; view.status(null); return; }
        view.activity?.(label, detail);
        if (detail) stepped?.(detail);
        onBrowserHandoff(detail, s.url, (t) => view.note(t), undefined, undefined, { turn, full: fullResults(client, turn) });
        doing = cleanCell(liveActivityText(label, detail));
        paint();
      }
    : undefined;
  try {
    for await (const d of client.followTask!(turn, { signal: ac.signal, ...(onActivity ? { onActivity } : {}) })) { reply += d; doing = null; view.status(null); say(d); }
  } catch (e) {
    if (!ac.signal.aborted) out(`\n(${cleanCell(plainError(e))})\n`);
  } finally {
    if (ticker) clearInterval(ticker);
    view.end();
    if (reply && !reply.endsWith('\n')) out('\n');
    if (busy) activeAsk?.whileBusy?.(null);
  }
}

async function watchTask(s: Session, id: string, irq: Interrupt, busy?: (view: TurnView) => (e: Entry) => boolean, shown = new Set<number>(), first: { task?: HarnessTask; turn?: Promise<string | null> } = {}, stepped?: (detail: AgentActivityDetail) => void): Promise<string | null> {
  const c = s.client!;
  const ac = new AbortController();
  irq.streaming = ac;
  let followed = '';
  let state: string | null = null;
  const pollView: TurnView = { live: false, write: (t) => out(t), note: (t) => out(`${t}\n`), status: () => undefined, refresh: () => undefined, end: () => undefined };
  const idle = busy ? busy(pollView) : null;
  let known = first.task;
  let nextTurn = first.turn;
  try {
    for (;;) {
      if (ac.signal.aborted) break;
      if (idle) activeAsk?.whileBusy?.(idle);
      const t = known ?? await c.getTask!(id);
      known = undefined;
      let asked = false;
      for (const r of [...(t.records ?? []), ...(t.outcome ?? [])]) {
        if (shown.has(r.id)) continue;
        shown.add(r.id);
        const ask = waitsOnOwner(r);
        for (const l of ask ? renderQuestion(r) : renderTaskRecord(r)) out(`${l}\n`);
        if (ask && t.state !== 'needs-input') { out('  (it goes on meanwhile)\n'); asked = true; }
      }
      if (asked && busy && activeInk && !outRedirect) { state = 'asks'; break; }
      if (t.state !== 'working' && t.state !== 'queued') {
        state = t.state;
        if (t.state !== 'needs-input') out(`(the task is ${cleanCell(t.state)})\n`);
        break;
      }
      const turn = await (nextTurn ?? openTaskTurn(c, id));
      nextTurn = undefined;
      if (!turn || turn === followed) { await pause(1500, ac.signal); continue; }
      followed = turn;
      await followTaskTurn(s, turn, ac, busy, stepped);
    }
  } catch (e) {
    if (!ac.signal.aborted) out(`(the task could not be read: ${cleanCell(plainError(e))})\n`);
  } finally {
    irq.streaming = null;
    if (idle) activeAsk?.whileBusy?.(null);
  }
  if (ac.signal.aborted) return 'left';
  return state;
}

/** (Re)establish the connection half of a session from a running URL. */
async function connectSession(s: Session, url: string): Promise<void> {
  s.url = url;
  s.sandboxId = sbid(url);
  // Pass the session's known agentId: the URL alone yields one only via
  // /hello's proof envelope, which a container without VERIFIED_FEEDBACK_ADDR
  // does not emit — and without it the handle would lose owner reauth.
  const agentId = /^\d+$/.test(s.agentId) ? BigInt(s.agentId) : undefined;
  // A /hello signed by the agent's key on chain says at once that the URL is
  // the agent's; without one the chain's card has to name the URL.
  const proven = agentId === undefined ? undefined
    : await s.ag.agent.client(agentId, { instanceId: clientInstanceId, known: { url } }).catch(() => undefined);
  s.client = proven && new URL(proven.base).origin === new URL(url).origin
    ? proven : await s.ag.agent.client(url, { instanceId: clientInstanceId, agentId });
  s.agentSeal ??= s.client.identity?.agentSeal;
  s.phase = 'running';
  // Take the single-driver seat (WeChat: the new login just wins; whoever
  // held it is told on their next message). Best-effort — a pre-seat
  // container 404s, and no seat is better than no session.
  try {
    await s.ag.agent.claimAgent(url, BigInt(s.agentId), clientInstanceId, s.client.identity);
  } catch { /* container predates the seat, or agentId unresolved — proceed */ }
  if (!s.agentSeal) {
    try {
      const hello = (await (await fetch(`${url}/hello`)).json()) as { agent?: string };
      if (hello.agent && /^0x[0-9a-fA-F]{40}$/.test(hello.agent)) s.agentSeal = hello.agent as `0x${string}`;
    } catch { /* /topup will say it's unavailable */ }
  }
}

/** LEGACY(framework-migration): the framework names GET /config offers
 *  ([] when it cannot be read). */
async function offeredFrameworks(attestorUrl: string): Promise<string[]> {
  try {
    const cfg = (await (await fetch(`${attestorUrl}/config`, { signal: AbortSignal.timeout(10_000) })).json()) as { frameworks?: { name?: unknown }[] };
    return (cfg.frameworks ?? []).map((f) => f?.name).filter((n): n is string => typeof n === 'string');
  } catch {
    return [];
  }
}

/** /config's sandbox_proxy_addr, fetched once per attestor (used to construct
 *  container URLs — the detail endpoint has no url field). */
const proxyAddrCache = new Map<string, Promise<string | undefined>>();
async function brokerOf(ag: AgenticID): Promise<{ app_id: string; url: string; signer: string | null } | null> {
  let cfg: Awaited<ReturnType<AgenticID['attestorConfig']>>;
  try {
    cfg = await ag.attestorConfig();
  } catch (e) {
    throw new CliError('UNKNOWN', "the attestor's /config could not be read — cannot tell how a sandbox is paid for here; try again", {
      details: { cause: e instanceof Error ? e.message : String(e) },
    });
  }
  return cfg.sandbox_broker ?? null;
}

function proxyAddrOf(attestorUrl: string): Promise<string | undefined> {
  let p = proxyAddrCache.get(attestorUrl);
  if (!p) {
    p = fetch(`${attestorUrl}/config`)
      .then((r) => r.json())
      .then((c) => (c as { sandbox_proxy_addr?: string }).sandbox_proxy_addr)
      .catch(() => { proxyAddrCache.delete(attestorUrl); return undefined; });
    proxyAddrCache.set(attestorUrl, p);
  }
  return p;
}

/** The agent's phase on one line, with why the container failed when it did. */
export function phaseLine(phase: string, failure?: string): string {
  return `  phase   ${phase}${failure ? ` — last error: ${failure}` : ''}\n`;
}

/** What the Ink view's footer says about an agent that is not running, with
 *  the way out ('' while it runs). */
export function phaseNote(phase: string, failure?: string): string {
  if (phase === 'running') return '';
  if (phase === 'stopped') return 'stopped — /start';
  if (phase === 'offline') return 'offline — /reset';
  if (phase === 'failed') return `failed — /reset${failure ? ` · ${failure}` : ''}`;
  if (phase === 'deploying') return 'deploying…';
  return phase;
}

/**
 * Re-read the deployment row and resync the session: the phase; the
 * container URL as soon as a sandbox exists (the sealed runtime serves /log
 * while still `deploying`), kept for the session's own requests and never
 * printed; the chat client only when running (and dropped again when not,
 * so a stale connection can't linger). What it says: the phase on one line,
 * every time (`always`) or when it moved (`moved`); under the Ink view
 * (`view`) nothing, as its footer shows the phase. Exported for the tests.
 */
export async function refreshSession(
  s: Session,
  say: 'always' | 'moved' | 'never' = 'always',
  view: { refresh(): void } | null = activeInk,
): Promise<void> {
  const before = s.phase;
  const d = (await (await fetch(`${s.attestorUrl}/deployment/${s.sealId}`)).json()) as {
    phase?: string; url?: string; sandbox_id?: string; sandbox_way?: string;
    agent_card?: { url?: string };
    container_stage?: { state?: string; reason?: string };
    preview_urls?: Record<string, unknown> | null;
    placement?: { preview_urls?: Record<string, unknown> } | null;
  };
  s.phase = d.phase ?? s.phase;
  const proxy = await proxyAddrOf(s.attestorUrl);
  // Prefer the attestor's own URL; some builds leave the top-level `url`
  // empty but fill agent_card.url (already the correct https base) — use
  // that (stripping the /hello path) before falling back to self-assembly.
  const url = agentUrlOf(d, proxy ?? null) ?? undefined;
  if (s.phase === 'running' && url) {
    if (!s.client || s.url !== url) await connectSession(s, url);
  } else {
    s.url = url;
    s.sandboxId = d.sandbox_id ?? s.sandboxId;
    s.client = undefined;
  }
  s.failure = d.container_stage?.state === 'failed' ? d.container_stage.reason ?? undefined : undefined;
  s.stale = false;
  if (view) { view.refresh(); return; }
  if (say === 'never' || (say === 'moved' && s.phase === before)) return; // background refresh: report only movement
  out(phaseLine(s.phase, s.failure));
}

/** How often an idle session re-reads the phase of an agent it believes running. */
export const PHASE_WATCH_MS = 30_000;

/** What an answer to a yes/no question says: y/yes, n/no, Enter (the
 *  default); null for anything else (asked again). Exported for the tests. */
export function yesNo(answer: string, dflt: boolean): boolean | null {
  const a = answer.trim().toLowerCase();
  if (!a) return dflt;
  if (a === 'y' || a === 'yes') return true;
  if (a === 'n' || a === 'no') return false;
  return null;
}

/** A yes/no question asked until it is answered y, yes, n, no or Enter. */
async function askYesNo(ask: (q: string) => Promise<string>, q: string, dflt: boolean): Promise<boolean> {
  for (;;) {
    const r = yesNo(await ask(q), dflt);
    if (r !== null) return r;
    out('  (y or n)\n');
  }
}

/** The wait before the next phase read: the base one after a read that
 *  worked, doubling after each that failed, up to five minutes. Exported for the tests. */
export function nextPhaseWait(prev: number, ok: boolean): number {
  return ok ? PHASE_WATCH_MS : Math.min(Math.max(prev, PHASE_WATCH_MS) * 2, 300_000);
}

/** The line for an agent the session believed running that is not any
 *  more, with the way back. Exported for the tests. */
export function phaseMovedText(phase: string): string {
  const back = phase === 'stopped' ? ' — /start' : phase === 'offline' || phase === 'failed' ? ' — /reset' : '';
  return `  phase   ${phase}${back}\n`;
}

/** An agent's container state just before a lifecycle request was sent. */
export interface LifecycleBaseline {
  /** The container stage's `at`, in ms (server clock); undefined when it has none. */
  at?: number;
  state?: string;
  sandboxId?: string;
  refusedAt?: string | null;
}

/**
 * Read the row a lifecycle request is about to change. The attestor answers
 * `/reset` and `/start` with 202 before its worker touches the row, so the
 * wait compares against this. The read is tried three times, one second
 * apart: when all three fail no request is sent, so an unreadable row cannot
 * end a wait as an old failure that looks new.
 */
export async function lifecycleBaseline(attestorUrl: string, sealId: `0x${string}`): Promise<LifecycleBaseline> {
  for (let attempt = 0; ; attempt++) {
    const row = await readLifecycleRow(attestorUrl, sealId);
    if (row) return row;
    if (attempt >= 2) throw new Error("Can't read the agent's state right now — try again.");
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
}

/** A row read longer ago than this, e.g. before a question was answered, is read again. */
const BASELINE_STANDS_MS = 5_000;

/** The row before a request ({@link lifecycleBaseline}), read while `ready`
 *  checks whether the request may go out. Null when it may not. */
export async function baselineWhile(ready: () => Promise<boolean>, attestorUrl: string, sealId: `0x${string}`, asked?: AskedAhead): Promise<LifecycleBaseline | null> {
  const began = asked?.at ?? Date.now();
  const early = asked ? asked.row.then((row) => row && baselineOf(row)) : lifecycleBaseline(attestorUrl, sealId).catch(() => null);
  if (!(await ready())) return null;
  const row = await early;
  return row && Date.now() - began < BASELINE_STANDS_MS ? row : lifecycleBaseline(attestorUrl, sealId);
}

function readLifecycleRow(attestorUrl: string, sealId: `0x${string}`): Promise<LifecycleBaseline | null> {
  return fetch(`${attestorUrl}/deployment/${sealId}`, { signal: AbortSignal.timeout(10_000) })
    .then(async (res) => (res.ok ? baselineOf((await res.json()) as Record<string, unknown>) : null))
    .catch(() => null);
}

function baselineOf(row: Record<string, unknown>): LifecycleBaseline {
  const d = row as { sandbox_id?: string; container_stage?: { state?: string; at?: string }; last_provision_error_at?: string | null };
  const at = Date.parse(d.container_stage?.at ?? '');
  return {
    at: Number.isFinite(at) ? at : undefined,
    state: d.container_stage?.state,
    sandboxId: d.sandbox_id,
    refusedAt: typeof d.last_provision_error_at === 'string' ? d.last_provision_error_at : null,
  };
}

export interface AskedAhead { at: number; row: Promise<Record<string, unknown> | null>; way: PayWay | null }

async function askAhead(
  ag: AgenticID, op: 'start' | 'reset', agent: { sealId: `0x${string}`; sandboxId?: string | null; payFrom?: PayWay | null }, given: PayWay | null = null,
): Promise<AskedAhead> {
  const way = given ?? (agent.sandboxId ? agent.payFrom ?? 'deposit' : (await brokerOf(ag).catch(() => undefined)) === null ? 'deposit' : null);
  return { ...ag.lookAhead(op, { sealId: agent.sealId, payFrom: way }), way };
}

function ownAgentNamed(input: string): OwnAgent | undefined {
  try {
    return pickRow(parseAgentRef(input), input, ownAgents);
  } catch {
    return undefined;
  }
}

function wayGiven(arg: string | undefined): PayWay | null {
  try {
    return parsePayArg(arg);
  } catch {
    return null;
  }
}

/**
 * Wait for a deployment to reach `running` by polling the attestor's public
 * /deployment/:sealId — and FAIL LOUD instead of hanging: a `failed`/`offline`
 * phase (or a failed container_stage) surfaces its recorded reason
 * immediately, and the timeout produces an error naming the last phase seen.
 *
 * With a `baseline` (the row read before a reset or start was sent), the row
 * as it was then is not this request's outcome: until the worker moves the
 * container on (a new start or create, a new sandbox, a stage written after
 * the baseline), the wait shows `queued` and neither a still-running old
 * container nor an earlier failure ends it.
 */
class WaitCancelled extends Error { constructor() { super('wait cancelled'); } }

const ARCHIVED_AFTER_MS = 60 * 60_000;
const FETCHED_BACK_FIRST = 'it has been stopped for over an hour: its files are fetched back first, which can take up to a minute';

function isArchived(before: LifecycleBaseline | undefined): boolean {
  return before?.state === 'stopped' && before.at !== undefined && Date.now() - before.at > ARCHIVED_AFTER_MS;
}

type WaitPlace = { underWay?: boolean; inSession?: boolean };

type Ended = { container_stage?: { reason?: string; at?: string }; last_provision_error?: string | null; last_provision_error_at?: string | null };

function isOfItsStop(d: Ended): boolean {
  return Date.parse(d.last_provision_error_at ?? '') >= Date.parse(d.container_stage?.at ?? '') - 2_000;
}

function whyItStopped(d: Ended): string {
  const said = d.last_provision_error && isOfItsStop(d) ? d.last_provision_error : d.container_stage?.reason ?? '';
  return /\s/.test(said) ? said.replace(/^(?:start|reset) refused: /, '') : '';
}

export async function pollRunning(
  attestorUrl: string,
  sealId: `0x${string}`,
  agentId: string,
  timeoutMs = 360000,
  signal?: AbortSignal,
  opts: { baseline?: LifecycleBaseline; intervalMs?: number; request?: 'start' | 'reset' } & WaitPlace = {},
): Promise<{ url: string }> {
  const { baseline, intervalMs = 1000, request, underWay = false, inSession = false } = opts;
  const typed = (verb: 'start' | 'reset'): string => (inSession ? `/${verb}` : `${verb} ${agentId}`);
  const isAboutThis = (verb: string): boolean => verb === request || (request === 'start' && !baseline?.sandboxId);
  const isTheOldOne = (sandbox: string | undefined): boolean => request === 'reset' && !!baseline?.sandboxId && sandbox === baseline.sandboxId;
  const deadline = Date.now() + timeoutMs;
  const t0 = Date.now();
  const watch = new RowWatch(`${attestorUrl}/deployment/${sealId}`, intervalMs);
  const proxy = proxyAddrOf(attestorUrl);
  const knock = knocker();
  let lastPhase = 'contacting attestor';
  let lastShown = '';
  if (request === 'start' && isArchived(baseline)) out(`  ${FETCHED_BACK_FIRST}\n`);
  // Whether the request has visibly started: a fresh `submitted` stage, a new
  // sandbox, or a stage written after the baseline other than the old
  // container's own running reports.
  let progressed = !baseline;
  let wasStarting = underWay;
  let endedAt: number | null = null;
  const itsTurnComesWithin = 30 * intervalMs;
  // Transient progress line between phase changes — a deploy sits minutes in
  // one phase with zero output otherwise. Repainted each second; phase-change
  // lines and the final result overwrite it. TTY only.
  const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
  let spin = 0;
  let spinnerShown = false;
  const clearSpinner = (): void => {
    if (!spinnerShown) return;
    if (activeInk) activeInk.status(null);
    else term('\r\x1b[2K');
    spinnerShown = false;
  };
  const ticker = process.stdout.isTTY
    ? setInterval(() => {
        if (signal?.aborted) return;
        spin = (spin + 1) % SPIN.length;
        const line = cleanCell(`${SPIN[spin]} ${lastPhase}… (${Math.floor((Date.now() - t0) / 1000)}s · Esc stops the wait, not the agent)`);
        // Under the Ink view: its status row.
        if (activeInk) activeInk.status(line);
        else term(`\r\x1b[2K  ${line}`);
        spinnerShown = true;
      }, 1000)
    : null;
  try {
  for (;;) {
    const row = await watch.look({ deadline, signal });
    if (signal?.aborted) throw new WaitCancelled();
    if (row) {
      const d = row as {
        phase?: string; url?: string; sandbox_id?: string; sandbox_way?: string;
        agent_card?: { url?: string };
        container_stage?: { state?: string; reason?: string; at?: string };
        preview_urls?: Record<string, unknown> | null;
        placement?: { preview_urls?: Record<string, unknown> } | null;
        last_provision_error?: string | null; last_provision_error_at?: string | null;
      };
      void proxy.then((addr) => knock(agentUrlOf(d, null) ?? agentUrlOf(d, addr ?? null)));
      if (!progressed && baseline) {
        const at = Date.parse(d.container_stage?.at ?? '');
        const fresh = Number.isFinite(at) && (baseline.at === undefined || at > baseline.at);
        const state = d.container_stage?.state;
        progressed = (fresh && !(state === 'confirmed' && (baseline.state === 'confirmed' || isTheOldOne(d.sandbox_id))))
          || (d.sandbox_id !== undefined && d.sandbox_id !== baseline.sandboxId);
      }
      lastPhase = progressed ? (d.phase ?? lastPhase) : 'queued';
      if (lastPhase !== lastShown) { clearSpinner(); out(`  … ${lastPhase}\n`); lastShown = lastPhase; }
      const refusedAt = typeof d.last_provision_error_at === 'string' ? d.last_provision_error_at : null;
      const refusal = request && baseline && refusedAt !== null && refusedAt !== baseline.refusedAt
        ? /^(start|reset) refused: ([\s\S]*)$/.exec(d.last_provision_error ?? '')
        : null;
      if (request && refusal && isAboutThis(refusal[1]!)) {
        const holds = d.phase === 'running'
          ? 'it still runs in its old sandbox'
          : d.phase === 'stopped'
            ? `it is stopped; ${typed('start')} brings it back`
            : `it is ${d.phase ?? 'as it was'}`;
        throw new CliError('UNKNOWN', `agent ${agentId} was not ${request === 'reset' ? 'reset' : 'started'}: ${refusal[2]} — ${holds}`, {
          remedy: `run \`${typed(request)}\` again once the cause is fixed`,
        });
      }
      if (progressed && d.phase === 'running' && !isTheOldOne(d.sandbox_id)) {
        // The record names no `url` of its own: its card's or a preview's, else
        // one made from the sandbox's id and the proxy GET /config names.
        const url = agentUrlOf(d, null) ?? agentUrlOf(d, await proxyAddrOf(attestorUrl) ?? null);
        if (url) return { url };
      }
      if (progressed && d.phase === 'deploying') {
        wasStarting = true;
        endedAt = null;
      }
      if (wasStarting && d.phase === 'stopped') {
        const why = whyItStopped(d);
        const seenBefore = endedAt;
        endedAt ??= Date.now();
        const isAnothers = refusal !== null && isOfItsStop(d);
        if (isAnothers ? seenBefore !== null && Date.now() - seenBefore > itsTurnComesWithin : why || seenBefore !== null) {
          throw new CliError('UNKNOWN', `agent ${agentId} did not start: ${why || 'it was stopped before it was up'}`, {
            remedy: `run \`${typed('start')}\` again once the cause is fixed`,
          });
        }
      }
      const reason = d.container_stage?.state === 'failed' ? d.container_stage?.reason : undefined;
      if (progressed && (d.phase === 'failed' || reason)) {
        throw new CliError('UNKNOWN', `agent ${agentId} did not start: ${reason ?? `phase=${d.phase}`}`, {
          remedy: `run \`${typed('reset')}\` to recreate the container once the cause is fixed`,
        });
      }
    }
    if (Date.now() > deadline) {
      if (!progressed) {
        throw new CliError('UNKNOWN', `agent ${agentId} did not come online: the attestor had not started this request after ${Math.round(timeoutMs / 1000)}s`, {
          remedy: 'a request that waits too long in the attestor\'s queue expires and leaves the agent as it was — run the command again',
        });
      }
      throw new CliError('UNKNOWN', `timed out after ${Math.round(timeoutMs / 1000)}s waiting for agent ${agentId} (last phase: ${lastPhase})`, {
        remedy: 'check `status` — provisioning can lag; retry the command when the phase moves',
      });
    }
  }
  } finally {
    if (ticker) clearInterval(ticker);
    clearSpinner();
  }
}

export async function retryMintRecovery(agent: AgentApi, sealId: `0x${string}`, opts?: ModelKeyLifecycleOpts): Promise<bigint> {
  const before = await agent.readStages(sealId);
  await agent.retry(sealId, opts);
  return await agent.waitForMint(sealId, { before });
}

/** pollRunning wired to the Esc/Ctrl-C interrupt: cancelling abandons the
 *  WAIT only — the lifecycle operation keeps going server-side. */
async function waitRunningInterruptible(irq: Interrupt, attestorUrl: string, sealId: `0x${string}`, agentId: string, baseline?: LifecycleBaseline, request?: 'start' | 'reset', place: WaitPlace = {}): Promise<{ url: string } | null> {
  const ac = new AbortController();
  irq.streaming = ac;
  const restore = historyAside(activeRl);
  try {
    return await duringWait(() => pollRunning(attestorUrl, sealId, agentId, 360000, ac.signal, { baseline, ...place, ...(request ? { request } : {}) }));
  } catch (e) {
    if (e instanceof WaitCancelled || ac.signal.aborted) {
      out('\n(wait cancelled — the operation continues server-side; check with `list` or re-enter with `use`)\n');
      return null;
    }
    throw e;
  } finally {
    restore?.(true);
    irq.streaming = null;
  }
}

export async function waitStopInterruptible(irq: Interrupt, run: (signal: AbortSignal) => Promise<{ phase: string } | void>): Promise<{ phase: string } | void | null> {
  const ac = new AbortController();
  irq.streaming = ac;
  const restore = historyAside(activeRl);
  try {
    return await duringWait(() => run(ac.signal));
  } catch (e) {
    if (e instanceof StopWaitCancelledError || ac.signal.aborted) {
      out('\n(wait ended — the stop continues server-side; `list` shows when it is through)\n');
      return null;
    }
    throw e;
  } finally {
    restore?.(true);
    irq.streaming = null;
  }
}

function stopRefusedText(agentId: string, reason: string | null, again: string): string {
  return `agent ${agentId} still runs and is still paid for${reason ? `: ${reason}` : ''} — ${again}\n`;
}

export function stopEndedText(agentId: string, phase: string | null | undefined): string {
  return phase === 'stopped' ? `agent ${agentId} stopped` : `agent ${agentId} is now ${phase ?? 'unknown'}`;
}

type KeyFn = (s: string | undefined, key: InkKey | undefined) => void | false;

/** What one stretch with the keys set aside has seen. */
type Aside = { typed: boolean; busyNoted?: boolean };
let aside: Aside | null = null;
let droppedNote = false;
type WaitIO = Pick<NonNullable<typeof shellIO>, 'keys' | 'onEscape' | 'cancelWait'> & { ask?: Ask };

/** The keys while they are set aside: a question the command asks takes
 *  them as usual (false: on to readline); otherwise Esc and Ctrl-C act, and
 *  any other key is dropped. Ctrl-C stops a wait, as Esc does; anything else
 *  in flight (a transaction, a write) cannot be stopped now, and one line
 *  says so. It never counts toward the double Ctrl-C that exits: that is the
 *  idle prompt's. */
function asideKeys(io: WaitIO, a: Aside): KeyFn {
  return (s, key) => {
    if ((activeAsk ?? io.ask)?.waiting?.()) return false;
    if (key?.name === 'escape') { io.onEscape(); return; }
    if (key?.ctrl && key.name === 'c') {
      if (io.cancelWait()) return;
      if (!a.busyNoted) {
        a.busyNoted = true;
        term('\r\x1b[2K'); // over a progress line, if one is showing; it draws again below
        out("(still working — this can't be stopped now)\n");
      }
      return;
    }
    if (typeof s === 'string' && /[^\x00-\x1f\x7f]/.test(s) && !key?.ctrl && !key?.meta) a.typed = true;
  };
}

/**
 * Set the plain prompt's keyboard aside while a command runs (the shell does
 * this for every manager command; duringWait for a wait elsewhere): readline
 * would echo a key typed meanwhile onto the command's output (`xyzdeposited
 * 0.1 OG`) and keep it as the start of the next command, which the prompt
 * then showed with the cursor before it. A question the command asks takes
 * keys as usual; Esc and Ctrl-C stop a wait (asideKeys); any other key is
 * dropped, and before the next prompt one line says so (flushDroppedNote).
 * Under the Ink view nothing is set aside: its editor keeps what is typed as
 * an editable line. Returns the function that gives the keys back; null when
 * nothing was set aside (no terminal, the Ink view, already aside).
 * Exported for the tests.
 */
export function keysAside(io: WaitIO | null = shellIO): (() => void) | null {
  const keys = io?.keys;
  if (!io || !keys || activeInk || aside) return null;
  const a: Aside = { typed: false };
  aside = a;
  keys.use(asideKeys(io, a));
  return () => {
    if (aside === a) {
      aside = null;
      if (!activeInk) keys.use(null);
    }
    if (a.typed) droppedNote = true;
  };
}

/** Runs `f` (a wait) with the keys set aside, as keysAside says. Exported for the tests. */
export async function duringWait<T>(f: () => Promise<T>, io: WaitIO | null = shellIO): Promise<T> {
  const back = keysAside(io);
  try {
    return await f();
  } finally {
    back?.();
  }
}

/** The note for keys dropped so far, now (before a session's entry card:
 *  the session's view has no readline prompt to note them at). */
function noteDroppedKeys(): void {
  if (aside?.typed) { aside.typed = false; droppedNote = true; }
  flushDroppedNote();
}

/** Runs `f` (a session entered from a command) with the keys back; aside
 *  again after. Keys dropped before it are noted first. */
async function keysBack<T>(f: () => Promise<T>, io: WaitIO | null = shellIO): Promise<T> {
  const a = aside;
  if (!io?.keys || !a) return f();
  noteDroppedKeys();
  aside = null;
  io.keys.use(null);
  try {
    return await f();
  } finally {
    if (!activeInk && !aside) {
      aside = a;
      io.keys.use(asideKeys(io, a));
    }
  }
}

/** The note that keys typed while they were aside were dropped: once, right
 *  before the next prompt, after what the command printed last. Exported for the tests. */
export function flushDroppedNote(): void {
  if (!droppedNote) return;
  droppedNote = false;
  out('(what was typed during the wait is not kept — type it again)\n');
}

/**
 * Every keypress through one listener that calls the shell's listeners in
 * the order they were added, or, while the Ink session view is up, only the
 * view's (`use`): readline must not edit a line it does not show. `drop`
 * takes listeners out for good (readline's, once it is closed).
 */
export function routeKeys(stdin: NodeJS.ReadStream, onEach: () => void = () => undefined): { use(f: KeyFn | null): void; drop(fs: unknown[]): void } {
  let shell = stdin.listeners('keypress') as KeyFn[];
  stdin.removeAllListeners('keypress');
  let only: KeyFn | null = null;
  stdin.on('keypress', (s: string | undefined, key: InkKey | undefined) => {
    onEach();
    // `false` from the one in use: the key goes on to the shell's listeners.
    if (only && only(s, key) !== false) return;
    for (const f of shell) f.call(stdin, s, key);
  });
  return {
    use: (f) => { only = f; },
    drop: (fs) => { shell = shell.filter((f) => !fs.includes(f)); },
  };
}

/** What run() sets up that the Ink session view takes over while it is up. */
let shellIO: {
  rl: readline.Interface;
  ask: Ask;
  keys: { use(f: KeyFn | null): void } | null;
  rlResize: Array<() => void>;
  onInterrupt(): void;
  onEscape(): void;
  /** Stop the wait under way (a cancellable one); false when there is none. */
  cancelWait(): boolean;
} | null = null;
let inkNoticeShown = false;
let inkEof = false;

/** is-in-ci's rule: there Ink prints only its last frame. */
function inCi(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.CI !== '0' && env.CI !== 'false'
    && ('CI' in env || 'CONTINUOUS_INTEGRATION' in env || Object.keys(env).some((k) => k.startsWith('CI_')));
}

/** Whether a session gets the Ink view: where a turn keeps its prompt on
 *  screen (livePromptOn), with both ends a terminal of a usable size, unless
 *  AGENTDNA_INK=off. */
function inkWanted(): boolean {
  return livePromptOn() && !!process.stdin.isTTY && !/^(0|off|false|no)$/i.test(process.env.AGENTDNA_INK ?? '') && !inCi()
    && (process.stdout.rows ?? 0) >= MIN_ROWS && (process.stdout.columns ?? 0) >= MIN_COLS;
}

/** Put the Ink view up for a session; null when it is not wanted or cannot start (the readline prompt then). */
async function openInk(agentId?: string, manager = false): Promise<InkScreen<Ask> | null> {
  const io = shellIO;
  if (!io?.keys || activeInk || !inkWanted()) return null;
  const lib = await loadInk();
  const say = (why: string): null => {
    if (!inkNoticeShown) out(`(the framed session view is not available: ${cleanCell(why)} — the plain prompt instead)\n`);
    inkNoticeShown = true;
    return null;
  };
  if (!lib) return say(inkLoadError() ?? 'Ink did not load');
  let screen: InkScreen<Ask>;
  try {
    screen = openInkScreen<Ask>({
      lib,
      stdout: process.stdout,
      stderr: process.stderr,
      makeAsk: (editor, echo) => lineQueue(editor, () => true, editor, { boxed: true, echo }),
      complete: (line) => completeLine(line, { completions: activeCompletions, args: activeArgs, models: chatModelIds, provider: completionProvider, providerModels: providerModelIds, credNames: credNamesFor }),
      onInterrupt: io.onInterrupt,
      onEscape: io.onEscape,
      summarize: activitySummary,
      ownerText: droppedShown,
      dropped: (line: string) => findDroppedFiles(line),
      onFiles: () => onCtrlO?.(),
      colors: !process.env.NO_COLOR,
    });
  } catch (e) {
    return say((e as Error).message);
  }
  // What was typed ahead goes along; the history is the session's own
  // (per agent), apart from the manager's.
  for (const e of io.ask.drain?.() ?? []) screen.ask.later?.(e);
  // The manager's view takes readline's history (the manager's) and gives it back.
  const rlHistory = (io.rl as unknown as { history?: string[] }).history;
  screen.editor.history = [...(agentId ? sessionHistories.get(agentId) ?? [] : manager ? rlHistory ?? [] : [])];
  inkAgent = agentId;
  inkManager = manager;
  inkEof = false;
  screen.editor.once('close', () => { inkEof = true; });
  for (const f of io.rlResize) process.stdout.off('resize', f);
  io.keys.use((s, key) => screen.key(s, key ?? {}));
  activeInk = screen;
  activeAsk = screen.ask;
  // What the one-shot commands print (status, doctor, …) goes into the view's transcript.
  setHumanSink((t) => out(t));
  return screen;
}

/** The agent whose session the Ink view is up for (its history goes back there). */
let inkAgent: string | undefined;
/** The Ink view is the manager's (its history is readline's). */
let inkManager = false;

/** The manager's framed view while it is up (managerRepl); an agent's session takes it down first. */
let managerInk: InkScreen<Ask> | null = null;
let managerTimer: ReturnType<typeof setInterval> | null = null;

/** Put the manager's view up: on the session's first screen (`start`, what the shell printed goes up into the scrollback) or a new one; `tick` every minute while it is up (the card read again). */
async function openManagerInk(mode: 'start' | 'clear', tick: () => void): Promise<void> {
  if (managerInk) return;
  const scr = await openInk(undefined, true);
  if (!scr) return;
  managerInk = scr;
  // Every line typed at the manager is a command: its output goes under it.
  scr.commandLines = true;
  if (mode === 'start') scr.startScreen(); else scr.clearScreen();
  // The card's balances and agents, read again every minute while it is up.
  managerTimer = setInterval(tick, CARD_POLL_MS);
  managerTimer.unref?.();
}

/** Take the manager's view down (an agent entered, quit, the input closed). */
async function closeManagerInk(): Promise<void> {
  if (managerTimer) clearInterval(managerTimer);
  managerTimer = null;
  const scr = managerInk;
  managerInk = null;
  if (scr) await closeInk(scr);
}

/** Take the Ink view down and give the terminal back to readline. */
async function closeInk(screen: InkScreen<Ask>): Promise<void> {
  if (activeInk !== screen) return;
  await screen.close();
  activeInk = null;
  setHumanSink(null);
  const io = shellIO;
  if (!io) return;
  activeAsk = io.ask;
  for (const e of screen.ask.drain?.() ?? []) io.ask.later?.(e);
  // The session's history stays the session's; the manager's goes back to readline.
  if (inkAgent) sessionHistories.set(inkAgent, [...screen.editor.history]);
  if (inkManager) {
    const h = (io.rl as unknown as { history?: string[] }).history;
    if (Array.isArray(h)) h.splice(0, h.length, ...screen.editor.history);
  }
  inkAgent = undefined;
  inkManager = false;
  for (const f of io.rlResize) process.stdout.on('resize', f);
  io.keys?.use(null);
  (io.rl as unknown as { prevRows?: number }).prevRows = 0;
  // Ctrl-D at the view's empty prompt leaves the shell, as at readline's.
  if (inkEof) { endedInInk = true; io.rl.close(); }
}

/** How often the Ink view re-reads the phase of an agent that is not running. */
const PHASE_POLL_MS = 10_000;
/** How often the Ink view reads the agent card's balances and warning again. */
const CARD_POLL_MS = 60_000;

/** The owner's message as the Ink view's transcript shows it: a file dragged
 *  in (attach.ts findDroppedFiles) by its name, `[image: cat.png]`, not its path. */
export function droppedShown(text: string): string {
  const parts = findDroppedFiles(text);
  if (!parts.some((p) => typeof p !== 'string')) return text;
  return parts.map((p) => {
    if (typeof p === 'string') return p;
    const name = basename(p.path);
    return /\.(png|jpe?g|gif|webp)$/i.test(name) ? `[image: ${name}]` : `[file: ${name}]`;
  }).join('');
}

/** Leave the shell: the Ink view first, so the terminal is left clean. */
async function quitShell(code: number, closeRl = false): Promise<never> {
  if (activeInk) await closeInk(activeInk);
  if (closeRl) shellIO?.rl.close();
  process.exit(code);
}

/** A session, under the Ink view when it can be up (inkView.ts), else at readline's prompt. */
async function enterSession(s: Session, ask: (q: string) => Promise<string>, irq: Interrupt, ctx: CommandContext): Promise<void> {
  // The manager's view goes down first: the session puts up its own.
  if (managerInk) {
    await closeManagerInk();
    ask = shellIO?.ask ?? ask;
  }
  // `/use <id>` leaves a session for another agent's: on to it, as `use` would.
  for (let cur: Session | null = s; cur;) {
    const ink = await openInk(cur.agentId);
    if (!ink) await sessionRepl(cur, ask, irq, ctx);
    else {
      try {
        await sessionRepl(cur, ink.ask, irq, ctx);
      } finally {
        await closeInk(ink);
      }
    }
    const next = switchTo;
    switchTo = null;
    cur = null;
    if (!next) break;
    try {
      cur = await attach(s.ag, requireAttestorUrl(ctx.env), next, ask);
    } catch (e) {
      if ((e as { code?: string }).code === 'ERR_USE_AFTER_CLOSE') throw e;
      if (isCancelled(e)) out('cancelled\n');
      else { const p = explainError(e); out(`error: ${p.message}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`); }
    }
  }
}

/** The agent `/use` named in a session: entered once that session is left (enterSession). */
let switchTo: string | null = null;

/** One of the owner's deployment rows as the manager shows it. */
function homeAgentOf(r: { agentId: bigint | null; sealId: string; phase: string; name: string | null; containerStatus?: { at?: string } | null; storage?: { state: string; endsAt: number | null } | null }): HomeAgent {
  return { agentId: r.agentId, sealId: r.sealId, phase: r.phase, name: r.name, reportAt: r.containerStatus?.at ?? null, storage: r.storage ?? null };
}

/**
 * The owner's agents in a drawer over the input (Ctrl-O at the manager, a
 * bare `use` or `/use`): ↑↓, Enter takes one, Esc closes. Resolves to what
 * `use` takes for it (its id, or its sealId before its mint), or null.
 * `rows` is null while they are read; `here`: the agent the session is in.
 */
function agentDrawer(scr: InkScreen<Ask>, o: { rows: () => readonly HomeAgent[] | null; note: () => string; here?: string }): Promise<string | null> {
  const listed = (): HomeAgent[] => sortAgents(o.rows() ?? []);
  return new Promise((resolve) => {
    let done = false;
    const finish = (id: string | null): void => { if (!done) { done = true; resolve(id); } };
    scr.openDrawer({
      title: 'your agents',
      hint: '↑↓ · Enter enters · Esc',
      items: () => listed().map((r) => ({
        label: `${PHASE_MARK[r.phase]?.[0] ?? '○'} ${agentLabel(r)}  ${cleanCell(r.name ?? '')}`,
        detail: `${cleanCell(r.phase)}${o.here && agentRef(r) === o.here ? ' · here' : ''}`,
      })),
      get empty() { return o.rows() ? 'no agents yet — deploy creates one' : ''; },
      note: o.note,
      pick: (i) => {
        const r = listed()[i];
        if (!r) return;
        finish(agentRef(r));
        scr.closeDrawer();
      },
      closed: () => finish(null),
    });
  });
}

/**
 * A list to choose from, in a drawer under the Ink view (askChoice's options,
 * the sessions, the tickets to rate): ↑↓, Enter takes the row, Esc closes.
 * `start`: the row chosen when it opens. Resolves to the row's index, or
 * null when it was closed. Exported for the tests.
 */
export function choiceDrawer(
  scr: Pick<InkScreen<Ask>, 'openDrawer' | 'closeDrawer'>,
  o: { title: string; hint?: string; rows: ReadonlyArray<{ label: string; detail?: string }>; start?: number; empty?: string },
): Promise<number | null> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (i: number | null): void => { if (!done) { done = true; resolve(i); } };
    scr.openDrawer({
      title: o.title,
      hint: o.hint ?? '↑↓ · Enter chooses · Esc',
      items: () => o.rows,
      ...(o.empty ? { empty: o.empty } : {}),
      start: o.start ?? 0,
      pick: (i) => { if (i < o.rows.length) { finish(i); scr.closeDrawer(); } },
      closed: () => finish(null),
    });
  });
}

/** One provider's tab in the subagent model picker (subagentPicker). */
export interface PickerTab {
  provider: string;
  /** The models it lists (chat with tool use); null: none known, a model id is typed (OpenAI, Anthropic). */
  models: string[] | null;
  /** The agent's own model, on its provider's tab: always offered, not ticked. */
  main?: string;
  /** What pays for it, on the bottom edge: `model key`, `key: my-openai`, `no key yet`. */
  note?: string;
}

/** A subagent model as the settings name it. */
export type SubagentModel = { provider: string; model: string; credential?: string };

/**
 * The subagent models in a drawer, a tab per provider (its title names them,
 * the one shown in brackets, with how many are ticked): ←→ go between the
 * providers, ↑↓ between the models, Space ticks or unticks one (at most
 * `max` in all), typing filters the tab's models (on a tab with none listed
 * it is the model id to add: Space or Enter adds it), Backspace takes a
 * letter back, Enter is done, Esc cancels. The models ticked at first come
 * first on their tab. Resolves to the ticked ones, or null when cancelled.
 * Exported for the tests.
 */
export function subagentPicker(
  scr: Pick<InkScreen<Ask>, 'openDrawer' | 'closeDrawer'>,
  o: { tabs: readonly PickerTab[]; chosen: ReadonlyArray<{ provider: string; model: string }>; max: number },
): Promise<Array<{ provider: string; model: string }> | null> {
  const key = (p: string, m: string): string => `${p}\u0000${m}`;
  const picked = new Map<string, { provider: string; model: string }>();
  for (const c of o.chosen) if (picked.size < o.max) picked.set(key(c.provider, c.model), { provider: c.provider, model: c.model });
  // Each tab's order, fixed when it opens: the ones ticked, then the rest.
  const orders = o.tabs.map((t) => {
    const ticked = o.chosen.filter((c) => c.provider === t.provider && c.model !== t.main).map((c) => c.model);
    return [...new Set([...ticked, ...(t.models ?? []).filter((m) => m !== t.main)])];
  });
  let tab = 0;
  let filter = '';
  let said = '';
  type Row = { model: string; kind: 'main' | 'model' | 'add' };
  const rows = (): Row[] => {
    const t = o.tabs[tab];
    const f = filter.trim().toLowerCase();
    const out: Row[] = [];
    if (t.main && (!f || t.main.toLowerCase().includes(f))) out.push({ model: t.main, kind: 'main' });
    for (const m of orders[tab]) if (!f || m.toLowerCase().includes(f)) out.push({ model: m, kind: 'model' });
    const typed = filter.trim();
    if (t.models === null && typed && !orders[tab].includes(typed) && typed !== t.main) out.push({ model: typed, kind: 'add' });
    return out;
  };
  const count = (p: string): number => [...picked.values()].filter((c) => c.provider === p).length;
  // The providers in a row, the one shown in brackets; too many for the
  // width, those around it (‹ › say more are on that side).
  const tabsRow = (w: number): string => {
    const names = o.tabs.map((t, i) => { const n = count(t.provider); const name = `${t.provider}${n ? ` (${n})` : ''}`; return i === tab ? `[${name}]` : name; });
    const all = names.join('  ');
    if (textCols(all) <= w) return all;
    let lo = tab;
    let hi = tab;
    const fits = (a: number, b: number): boolean => textCols(`${a > 0 ? '‹ ' : ''}${names.slice(a, b + 1).join('  ')}${b < names.length - 1 ? ' ›' : ''}`) <= w;
    while (true) {
      if (hi + 1 < names.length && fits(lo, hi + 1)) hi++;
      else if (lo > 0 && fits(lo - 1, hi)) lo--;
      else break;
    }
    return `${lo > 0 ? '‹ ' : ''}${names.slice(lo, hi + 1).join('  ')}${hi < names.length - 1 ? ' ›' : ''}`;
  };
  const tick = (r: Row | undefined): void => {
    said = '';
    if (!r || r.kind === 'main') { if (r) said = 'the agent\'s own model is always offered'; return; }
    const p = o.tabs[tab].provider;
    const k = key(p, r.model);
    if (picked.has(k)) { picked.delete(k); return; }
    if (picked.size >= o.max) { said = `at most ${o.max}`; return; }
    if (r.kind === 'add') { orders[tab].push(r.model); filter = ''; }
    picked.set(k, { provider: p, model: r.model });
  };
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: Array<{ provider: string; model: string }> | null): void => { if (!done) { done = true; resolve(v); } };
    scr.openDrawer({
      title: 'subagent models',
      hint: '←→ ↑↓ · Space ticks · Enter done · Esc',
      header: tabsRow,
      items: () => rows().map((r) => r.kind === 'main'
        ? { label: `    ${r.model}`, detail: 'its own model · always offered' }
        : r.kind === 'add'
          ? { label: `+ add ${r.model}`, detail: 'Space or Enter' }
          : { label: `${picked.has(key(o.tabs[tab].provider, r.model)) ? '[x]' : '[ ]'} ${r.model}` }),
      get empty() { return o.tabs[tab].models === null ? 'type a model id, then Space to add it' : 'no model matches'; },
      note: () => [o.tabs[tab].note ?? '', filter ? `filter: ${filter}` : (o.tabs[tab].models?.length ?? 0) > 8 ? 'type to filter' : '', said].filter(Boolean).join(' · '),
      key: (str, k, at) => {
        const list = rows();
        if (k.name === 'left' || k.name === 'right') {
          tab = (tab + (k.name === 'left' ? -1 : 1) + o.tabs.length) % o.tabs.length;
          filter = '';
          said = '';
          return { at: 0 };
        }
        if (k.name === 'space' || str === ' ') { tick(list[Math.min(at, list.length - 1)]); return true; }
        if (k.name === 'return' || k.name === 'enter') {
          const r = list[Math.min(at, list.length - 1)];
          if (r?.kind === 'add') { tick(r); return true; }
          finish([...picked.values()]);
          scr.closeDrawer();
          return true;
        }
        if (k.name === 'backspace') { filter = filter.slice(0, -1); return { at: 0 }; }
        if (typeof str === 'string' && str.length === 1 && str > ' ' && !k.ctrl && !k.meta) { filter += str; return { at: 0 }; }
        return false;
      },
      pick: () => undefined,
      closed: () => finish(null),
    });
  });
}

type ModelCaps = Array<{ id: string; chat: boolean; tools: boolean }>;
/** Providers' model catalogs read with a client, for MODEL_CAPS_TTL_MS: the picker opens at once the second time. */
const modelCapsCache = new WeakMap<AgenticID, Map<string, { at: number; caps: Promise<ModelCaps> }>>();
const MODEL_CAPS_TTL_MS = 10 * 60_000;

/** A provider's models with their capabilities: from the cache, else read (once more after a failure: the 0G router's catalog can take 9 s of the 10 s allowed). Rejects when both reads fail. */
function cachedModelCaps(ag: AgenticID, provider: string): Promise<ModelCaps> {
  let mine = modelCapsCache.get(ag);
  if (!mine) modelCapsCache.set(ag, mine = new Map());
  const cache = mine;
  const hit = cache.get(provider);
  if (hit && Date.now() - hit.at < MODEL_CAPS_TTL_MS) return hit.caps;
  const read = (): Promise<ModelCaps> => ag.agent.listModelCaps({ provider, maxAgeMs: PROVIDERS_STAND_MS });
  const made = { at: Date.now(), caps: read().catch(() => read()) };
  cache.set(provider, made);
  made.caps.catch(() => { if (cache.get(provider) === made) cache.delete(provider); });
  return made.caps;
}

/** The hosts a provider's key is used on: its preset's (credentials.ts), else its endpoints'. */
function providerHosts(p: InferenceProvider): string[] {
  const preset = CRED_PRESETS[p.id]?.hosts;
  if (preset?.length) return preset;
  return Object.values(p.endpoints ?? {}).flatMap((u) => { try { return u ? [new URL(u).hostname] : []; } catch { return []; } });
}

/**
 * How to store a key that pays `provider`, as `cred set` arguments: its
 * preset when there is one, else its endpoints' hosts with the header its
 * wire format takes the key in (OpenAI's `Authorization: Bearer`,
 * Anthropic's `x-api-key`). null: no host known. Exported for the tests.
 */
export function providerKeyArgs(p: InferenceProvider): { args: string[]; what: string; create?: string } | null {
  const preset = CRED_PRESETS[p.id];
  if (preset) return { args: [`preset=${p.id}`], what: preset.description, create: preset.create };
  const hosts = providerHosts(p);
  if (!hosts.length) return null;
  const anthropic = p.formats.includes('anthropic') && !p.formats.includes('openai');
  return { args: [`host=${hosts.join(',')}`, anthropic ? 'header=x-api-key: {v}' : 'header=Authorization: Bearer {v}'], what: `${p.name || p.id} API key` };
}

/** The owner credentials that can pay `provider`: ones filled into requests on its hosts. Exported for the tests. */
export function credentialsFor(provider: InferenceProvider, defs: ReadonlyArray<{ name: string; hosts: string[]; use?: string }>): string[] {
  const hosts = providerHosts(provider);
  return defs.filter((d) => (d.use ?? 'inject') === 'inject' && !d.name.startsWith(MODEL_KEY_PREFIX) && d.hosts.some((h) => hosts.includes(h))).map((d) => d.name);
}

/**
 * The subagent models chosen in the picker (subagentPicker) for the settings
 * `doc`, under the Ink view: a tab per provider the attestor offers (the
 * agent's own first), its models from the provider's catalog; ticked at
 * first, the ones the settings name, else the main model's fast sibling
 * (subagentSibling). Then a key for each other provider ticked: an owner
 * credential that can pay it (asked which when several), else one stored
 * now with the key the owner pastes (its preset's hosts); Enter leaves that
 * provider out. Resolves to the list to write; null when the owner
 * cancelled; undefined where there is no view to pick in (the caller fills
 * in a default).
 */
/**
 * Said when a write changes the subagent models: a session already going
 * keeps the list it started with (DSH records it once per session), so new
 * sessions, tasks and a cleared main take the new one. Null otherwise.
 */
export function subagentModelsNote(current: SettingsDoc | null, next: SettingsDoc): string | null {
  const list = (d: SettingsDoc | null): unknown => {
    const o = d?.others;
    return o && typeof o === 'object' && !Array.isArray(o) ? (o as Record<string, unknown>).subagentModels ?? null : null;
  };
  const after = list(next);
  if (!Array.isArray(after) || !after.length || JSON.stringify(list(current)) === JSON.stringify(after)) return null;
  return 'subagent models: new sessions (/sessions new) and tasks use these; a session already going, main included, keeps the models it started with (/clear starts main again with these)';
}

/** How many entries the picker's ticks write (subagentEntries): a stored model counts each of its entries. */
export function subagentEntryCount(picked: Array<{ provider: string; model: string }>, stored: SubagentModel[] | null): number {
  return picked.reduce((n, m) => n + Math.max(1, (stored ?? []).filter((s) => s.provider === m.provider && s.model === m.model).length), 0);
}

/**
 * The entries the picker's ticks write. A model the settings name already
 * keeps its entries as they are (the credential each names, several when
 * several do); a new one on the main provider is paid with the model key;
 * one on another provider with the key `pay` names for it, left out without.
 */
export function subagentEntries(picked: Array<{ provider: string; model: string }>, stored: SubagentModel[] | null, main: string, pay: Map<string, string | null>): SubagentModel[] {
  const out: SubagentModel[] = [];
  for (const m of picked) {
    const k = (stored ?? []).filter((s) => s.provider === m.provider && s.model === m.model);
    if (k.length) { out.push(...k); continue; }
    if (m.provider === main) { out.push({ provider: m.provider, model: m.model }); continue; }
    const c = pay.get(m.provider);
    if (c) out.push({ provider: m.provider, model: m.model, credential: c });
  }
  return out;
}

async function chooseSubagentModels(ag: AgenticID, sealId: `0x${string}`, doc: SettingsDoc, ask: (q: string) => Promise<string>, agentUrl?: string): Promise<SubagentModel[] | null | undefined> {
  const scr = activeInk;
  if (!scr || outRedirect) return undefined;
  const main = doc.provider ?? '0g-compute';
  scr.status('reading the models and keys…');
  let defs: Array<{ name: string; hosts: string[]; use?: string }> = [];
  // Providers whose catalog could not be read (twice): their tab says so and takes a typed id.
  const unread = new Set<string>();
  let providers: InferenceProvider[];
  let models: Array<string[] | null>;
  try {
    providers = await ag.agent.refreshProviders({ maxAgeMs: PROVIDERS_STAND_MS }).catch(() => knownProviders);
    if (!providers.some((p) => p.id === main)) providers = [...providers, { id: main, name: main, formats: [] } as InferenceProvider];
    // The attestor's providers: sealed resolves a subagent's provider through
    // the image's built-in registry, else through the attestor's signed one.
    providers = [...providers.filter((p) => p.id === main), ...providers.filter((p) => p.id !== main)];
    [models, defs] = await Promise.all([
      Promise.all(providers.map((p) => (p.modelCatalog
        ? cachedModelCaps(ag, p.id).then((c) => c.filter((m) => m.chat && m.tools).map((m) => m.id), () => { unread.add(p.id); return null; })
        : Promise.resolve(p.models?.length ? p.models.map((m) => m.id) : null)))),
      ag.credentials.get(sealId).then((c) => c.definitions as typeof defs, () => []),
    ]);
  } finally {
    scr.status(null);
  }
  const stored = Array.isArray((doc.others as Record<string, unknown> | undefined)?.subagentModels)
    ? ((doc.others as Record<string, unknown>).subagentModels as SubagentModel[]) : null;
  const mainIdx = providers.findIndex((p) => p.id === main);
  const sibling = models[mainIdx] ? subagentSibling(doc.model, main, models[mainIdx]!.map((id) => ({ id, chat: true, tools: true }))) : null;
  // What the settings name on a provider the attestor does not list is not carried on.
  const chosen = (stored ?? (sibling ? [{ provider: main, model: sibling }] : [])).filter((m) => providers.some((p) => p.id === m.provider));
  const dropped = (stored ?? []).filter((m) => !providers.some((p) => p.id === m.provider));
  if (dropped.length) say(`${dropped.map((m) => `${m.provider}/${m.model}`).join(', ')}: ${dropped.length === 1 ? 'a provider' : 'providers'} the attestor does not list (only ${[...new Set(providers.map((p) => p.id))].join(', ')}), so ${dropped.length === 1 ? 'it is' : 'they are'} left out\n`);
  const tabs: PickerTab[] = providers.map((p, i) => {
    const keys = p.id === main ? [] : credentialsFor(p, defs);
    return {
      provider: p.id,
      models: models[i],
      ...(p.id === main && doc.model ? { main: doc.model } : {}),
      note: [p.id === main ? 'paid with the model key' : keys.length ? `key: ${keys.join(', ')}` : 'no key yet — asked after Enter',
        unread.has(p.id) ? 'its model list could not be read — type a model id' : ''].filter(Boolean).join(' · '),
    };
  });
  const picked = await subagentPicker(scr, { tabs, chosen, max: MAX_SUBAGENT_MODELS });
  if (!picked) return null;
  // A model the settings name on several keys writes each of them: the cap counts entries.
  const entries = subagentEntryCount(picked, stored);
  if (entries > MAX_SUBAGENT_MODELS) {
    say(`${entries} entries ticked (a model the settings name on several keys counts each): at most ${MAX_SUBAGENT_MODELS} — nothing written; untick some and run /settings subagents again\n`);
    return null;
  }
  // A model ticked that the settings name already keeps its entries as they
  // are (the credential each names, several when several do); a key for each
  // other provider of the rest.
  const kept = (m: { provider: string; model: string }) => (stored ?? []).some((s) => s.provider === m.provider && s.model === m.model);
  const out: SubagentModel[] = [];
  const pay = new Map<string, string | null>();
  for (const p of [...new Set(picked.filter((m) => !kept(m)).map((m) => m.provider))]) {
    if (p === main) continue;
    const def = providers.find((x) => x.id === p)!;
    const before = stored?.find((m) => m.provider === p && m.credential)?.credential;
    const fits = credentialsFor(def, defs);
    if (before && fits.includes(before)) { pay.set(p, before); continue; }
    if (fits.length === 1) { pay.set(p, fits[0]); continue; }
    if (fits.length > 1) { pay.set(p, await askChoice(ask, `keys that pay ${p}`, `${p} key`, fits.map((id) => ({ id })), 0)); continue; }
    const how = providerKeyArgs(def);
    if (!how) {
      say(`${p}: no key the subagents can use, and the provider registry names no host for it — its models are left out\n`);
      pay.set(p, null);
      continue;
    }
    let name = `${p}-subagents`;
    for (let n = 2; defs.some((d) => d.name === name); n++) name = `${p}-subagents-${n}`;
    try {
      // What to paste is said when the prompt for it comes up (a failure before it asks nothing).
      const io = credIO(ask);
      const secret = io.secret;
      io.secret = () => { say(`${p}: the subagents need a ${how.what}${how.create ? ` (get one at ${how.create})` : ''} — it is stored as the credential ${name}\n`); return secret(`${how.what} for the subagents (Enter skips ${p}, Ctrl-C cancels): `); };
      await credOp(ag, sealId, ['set', name, ...how.args], io, agentUrl);
      defs = [...defs, { name, hosts: providerHosts(def), use: 'inject' }];
      pay.set(p, name);
    } catch (e) {
      if (isCancelled(e)) throw e;
      const why = explainError(e).message;
      // A set this SDK cannot read back (a web login, from a newer CLI): stored there, it is found here.
      const unknown = /stored value is not the signed one|cannot be used/.test(why);
      say(`${p}: no key stored — its models are left out (${why})${unknown ? `\n  the agent's credentials hold an entry this CLI cannot read (a web login): store the key with a CLI that has web logins — cred <agent> set ${name} ${how.args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')} — then /settings subagents finds it` : ''}\n`);
      pay.set(p, null);
    }
  }
  out.push(...subagentEntries(picked, stored, main, pay));
  // Some left out for want of a key: nothing written without the owner's word.
  const left = picked.filter((m) => !out.some((o) => o.provider === m.provider && o.model === m.model));
  if (left.length) {
    const rest = out.length ? out.map((m) => m.model).join(', ') : 'none (only the agent\'s own model)';
    if (!(await askYesNo(ask, `${left.map((m) => `${m.provider}/${m.model}`).join(', ')} left out (no key). Write the rest — ${rest}? [y/N] `, false))) return null;
  }
  return out;
}

/** The shell ended from the Ink view (its last frame ends the line). */
let endedInInk = false;

/** Shared interrupt state: set while an L2 turn streams; Esc/Ctrl-C abort it.
 *  `brake` is the server-side stop for the CURRENT session's agent — wired
 *  while inside an L2 session so Esc at an idle prompt can still stop a task
 *  running in the background (e.g. an orphaned turn whose stream died). */
interface Interrupt {
  streaming: AbortController | null;
  brake: (() => void) | null;
  detach?: boolean;
}

export async function run(ctx: CommandContext): Promise<void> {
  if (ctx.json) {
    throw new CliError('BAD_FLAG', 'interactive mode has no --json output', {
      remedy: 'use `status`/`list --json` for machine-readable output',
    });
  }

  // readline's own key and resize handlers, told apart from the shell's:
  // the Ink session view sets them aside while it is up.
  const keysBefore = process.stdin.listeners('keypress');
  const resizeBefore = process.stdout.listeners('resize');
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    // TTY features only on an actual TTY. Hardcoding true broke every piped
    // use at once: readline echoed raw input back to stdout (INCLUDING the
    // login private key — the exact leak the no---private-key-flag rule
    // exists to prevent), emitted cursor control sequences that NO_COLOR
    // can't suppress, and its line editor raced the async banner for early
    // input. (feedback.md F11/F6/F5)
    terminal: process.stdin.isTTY === true && process.stdout.isTTY === true,
    // A standalone Esc must clear/cancel before the owner starts typing
    // again. Node's 500 ms default otherwise swallows the next key as Alt.
    escapeCodeTimeout: 25,
    // Tab completion on the command word. One readline serves both levels,
    // so the candidate set is swapped by whichever REPL loop is active
    // (activeCompletions); empty line + Tab lists everything.
    // While a turn runs with the prompt on screen, Tab queues what is typed
    // instead (livePrompt.ts).
    completer: (line: string): [string[], string] => (liveKeys.tab() ? [[], line] : shellComplete(line)),
  });
  const rlKeys = process.stdin.listeners('keypress').filter((f) => !keysBefore.includes(f));
  const rlResize = process.stdout.listeners('resize').filter((f) => !resizeBefore.includes(f)) as Array<() => void>;
  activeRl = rl;
  const ask = lineQueue(rl, () => !!process.stdin.isTTY, process.stdin);
  activeAsk = ask;
  // Bracketed paste: the terminal marks a paste, so its lines stay one
  // message (lineQueue). Off again on every way out — exit, Ctrl-C twice, a
  // crash (the exit event), SIGTERM — so the owner's shell is not left in it.
  if (rl.terminal) {
    term(PASTE_ON);
    process.on('exit', () => { process.stdout.write(PASTE_OFF); });
    process.once('SIGTERM', () => { activeInk?.closeNow(); process.exit(143); });
  }
  const irq: Interrupt = { streaming: null, brake: null };

  // A question (not the shell's prompt) is waiting: cancel it, and the
  // command that asked. Under the Ink view it stays in the transcript as asked.
  const cancelQuestion = (): boolean => {
    const a = activeAsk ?? ask;
    const w = a.waiting?.();
    const typed = activeInk?.editor.line ?? '';
    if (!a.cancel?.()) return false;
    if (activeInk) activeInk.cancelled(w?.q ?? '', typed);
    else out('\n');
    return true;
  };
  const leaving = ctrlCSteps();
  const onInterrupt = (): void => {
    if (cancelQuestion()) return;
    if (irq.streaming) { irq.streaming.abort(); return; } // interrupt the turn, stay in the REPL
    // Text in the box: Ctrl-C clears it (its earlier lines too) first.
    if ((activeAsk ?? ask).clearBox?.()) return;
    // One layer at a time: a session goes back to the manager, the manager exits.
    const step = leaving(sessionSealId !== null, Date.now());
    if (step === 'back') { if (activeInk) activeInk.submit('/back'); else rl.write('/back\n'); return; }
    if (step === 'exit') { if (!activeInk && rl.terminal) term('\n'); void quitShell(0, true); return; }
    if (activeInk) { out(`${step}\n`); return; }
    // Above the prompt: written below it, readline's redraw of a prompt that
    // starts with a newline would erase it.
    printAbovePrompt(step, rl);
  };
  const onEscape = (): void => {
    if (cancelQuestion()) return;
    if (irq.streaming) { irq.streaming.abort(); return; }
    if ((activeAsk ?? ask).clearBox?.()) return; // text in the box: Esc clears it
    irq.brake?.(); // idle Esc in a session: stop a background/orphaned task
  };
  rl.on('SIGINT', onInterrupt);
  // Keys dropped while a command ran are noted right before the next prompt.
  const promptLine = rl.prompt.bind(rl);
  rl.prompt = (preserveCursor?: boolean): void => { flushDroppedNote(); promptLine(preserveCursor); };
  readline.emitKeypressEvents(process.stdin, rl);
  // The live prompt sees each key before readline handles it and after
  // readline and the line queue have (livePrompt.ts).
  process.stdin.prependListener('keypress', (_s, key) => liveKeys.before(key));
  process.stdin.on('keypress', (_s, key) => liveKeys.after(key));
  keepConnections();
  const warmUp = warmer(async () => {
    const attestorUrl = ctx.env.attestorUrl;
    if (!attestorUrl) return [];
    const ag = await cachedClient?.ag;
    return placesOf(attestorUrl, ag ? await ag.attestorConfig().catch(() => null) : null);
  });
  process.stdin.on('keypress', (_s, key) => {
    if (key?.name === 'escape') onEscape();
  });
  // One route for the keys on a terminal: the listeners above in their
  // order, or, while the Ink session view is up, the view alone.
  const keys = rl.terminal ? routeKeys(process.stdin, warmUp) : null;
  rl.on('close', () => keys?.drop(rlKeys));
  const cancelWait = (): boolean => {
    if (!irq.streaming) return false;
    irq.streaming.abort();
    return true;
  };
  shellIO = { rl, ask, keys, rlResize, onInterrupt, onEscape, cancelWait };
  if (keys && inkWanted()) void loadInk(); // loaded while the banner prints

  try {
    // Shortcut: `0g-agentdna <agent>` links straight into L2, then drops to L1.
    if (ctx.positionals[0]) {
      // Validate the argument BEFORE demanding a wallet: a typo'd agent ref
      // must exit 2 (BAD_AGENT_REF) per the --help EXIT CODES contract, not
      // masquerade as a missing-wallet error. (feedback.md F1)
      parseAgentRef(ctx.positionals[0]);
      const ag = await withWallet(ctx);
      try {
        const s = await attach(ag, requireAttestorUrl(ctx.env), ctx.positionals[0], ask);
        await enterSession(s, ask, irq, ctx);
      } catch (e) {
        if (!isCancelled(e)) throw e;
        out('cancelled\n');
      }
    }
    await managerRepl(ctx, ask, irq);
  } catch (e) {
    // stdin EOF (piped input, Ctrl-D) closes readline while a question is
    // pending — that's a normal way to leave, not an error. On a terminal the
    // owner's shell prompt starts on a line of its own.
    if ((e as { code?: string }).code !== 'ERR_USE_AFTER_CLOSE') throw e;
    // At readline's prompt the cursor sits after it: the owner's shell
    // prompt starts on a line of its own.
    if (rl.terminal && !endedInInk) term('\n');
  } finally {
    rl.close();
  }
}

/** Resolve an agent ref to this wallet's deployment row (owner listing —
 *  lifecycle verbs need sandboxId, which the public listing withholds). */
async function myRow(ag: AgenticID, refInput: string): Promise<{ sealId: `0x${string}`; agentId: string; minted: boolean; phase: string; sandboxId?: string; framework?: string | null; payFrom?: '0g-account' | 'deposit' | null; placement?: { hourlyMicros: number | null; stoppedHourlyMicros: number | null } | null }> {
  const ref = parseAgentRef(refInput);
  const rows = await ag.agent.listMyDeployments();
  rememberMine(rows);
  const row = pickRow(ref, refInput, rows);
  if (!row) {
    // Say WHICH of the two things went wrong: the agent doesn't exist here,
    // or it exists but belongs to another wallet (owner-only action).
    const pub = await ag.agent.listDeployments().catch(() => []);
    const exists = !!pickRow(ref, refInput, pub);
    throw new CliError(
      'AGENT_NOT_FOUND',
      exists
        ? `agent ${cleanCell(refInput)} is not yours`
        : `agent ${cleanCell(refInput)} does not exist on this attestor`,
      { remedy: exists ? 'check `whoami` — are you on the right wallet? `list` marks yours with *' : '`list` shows the agents here (* marks yours)' },
    );
  }
  // An agent without an agentId yet is named by its sealId prefix, the
  // handle every command accepts for it (`list` shows the same).
  const minted = row.agentId !== undefined && row.agentId !== null;
  return { sealId: row.sealId, agentId: minted ? String(row.agentId) : sealPrefixOf(row.sealId), minted, phase: row.phase ?? 'unknown', sandboxId: (row as { sandboxId?: string | null }).sandboxId ?? undefined, framework: (row as { framework?: string | null }).framework ?? null, payFrom: (row as { payFrom?: '0g-account' | 'deposit' | null }).payFrom ?? null, placement: (row as { placement?: { hourlyMicros: number | null; stoppedHourlyMicros: number | null } | null }).placement ?? null };
}

async function payWayRowOf(ag: Pick<AgenticID, 'agent'>, sealId: `0x${string}`): Promise<{ sealId: `0x${string}`; sandboxId: string | null; payFrom: '0g-account' | 'deposit' | null }> {
  try {
    return await ag.agent.deployment(sealId);
  } catch (e) {
    throw new CliError('UNKNOWN', "the agent's /deployment row could not be read — cannot tell how its sandbox is paid for; try again", {
      details: { cause: e instanceof Error ? e.message : String(e) },
    });
  }
}

async function myRowForLifecycle(ag: AgenticID, refInput: string) {
  try {
    return await myRow(ag, refInput);
  } catch (e) {
    if (e instanceof CliError) throw e;
    throw new CliError('UNKNOWN', 'your agent rows could not be read — cannot tell how its sandbox is paid for; try again', {
      details: { cause: e instanceof Error ? e.message : String(e) },
    });
  }
}

/** `0x` + the first 10 hex of a sealId: an unminted agent's handle. */
function sealPrefixOf(sealId: string): string {
  return `0x${sealId.slice(2, 12)}`;
}

// ── L1: manager REPL ─────────────────────────────────────────────────────────

const L1_HELP =
  'commands: list [--all] [--running] · use [id] · hello <id> [full] · call <id> · rate <id> · deploy · start/stop/reset <id> [pay=0g-account|deposit] · settings <id> · cred <id> · status <id> · account [topup [dollars]|allow <days>|revoke] · allowance [id] [dollars] · storage [id] · balance · deposit · withdraw · ack · login · whoami · doctor · providers · releases · help [command] · quit';

/** A `·`-separated list wrapped to `width` between items, never inside one. */
export function fitItems(text: string, width: number | undefined): string {
  if (!width) return text;
  // Items packed onto rows; a row after the first starts under the list.
  const rows: string[] = [];
  let row = '';
  for (const item of text.split(' · ')) {
    const next = row ? `${row} · ${item}` : item;
    if (row && textCols(next) + 2 > width) { rows.push(`${row} ·`); row = `  ${item}`; } else row = next;
  }
  rows.push(row);
  return rows.join('\n');
}

// LEGACY(framework-migration): the reset entry's "retired framework" clause.
const L1_HELP_FULL = `manager commands
  list [--all] [--running]
                          your agents on this attestor, the running first; with
                          --all every agent on it (* = owned by your wallet);
                          with --running only the running ones
  use [agentId|sealId]    enter YOUR agent's session — works in ANY phase;
                          bare (or Ctrl-O at the framed prompt): pick one of
                          your agents, ↑↓ and Enter
  hello <agentId|sealId> [full]
                          any agent's public /hello: identity, serve-proof
                          verification, its services one per line and its
                          owner routes on one line, by kind; full prints
                          every field (with a wallet configured it also
                          banks a rating ticket, see rate)
  call <id> [path [body]] use an agent's public service as a client; the
                          response banks a rating ticket (bare call = list
                          its services)
  rate <id> [score] [/ep] rate an agent on-chain (canonical 8004 + TEE mark).
                          Spends a ticket banked by call/hello (<1h) — no
                          interaction, no rating; picks among multiple
                          tickets; owners cannot rate their own agents
  deploy                  new-agent wizard (model), then chat; where the
                          attestor takes a 0G account it asks who pays
  start <id>              start a stopped agent
  stop <id>               stop a running agent (waited for; the row says when)
  reset <id> [pay=0g-account|deposit]
                          recreate an agent's container on 0g-harness (one
                          on a retired framework is converted; uses the
                          stored key from \`login\`); a running sandbox
                          changes its purse only with reset
  retry <id|sealId> [pay=0g-account|deposit]
                          resume a FAILED deploy/clone under the same identity
                          (re-runs the failed on-chain stages; reset after);
                          a running sandbox changes its purse only with reset
  settings <id> [k=v …]   show the agent's configuration document (which model
                          it thinks with, and how hard); with assignments —
                          model=… provider=… thinking=low|high|max
                          others=<json> — merge and write it (owner-signed).
                          settings <id> versions lists the versions a
                          0g-harness agent can be pinned to (sealed=…
                          harness=…)
  cred <id> [sub …]       the agent's credentials (API keys, tokens): bare
                          lists them (never values); set <name> [k=v …] adds
                          or changes one (preset=<name> — cred presets lists
                          them, host=, header='Name: … {v}', basic=, query=,
                          body=, path=yes, use=sign signer=<json>,
                          reveal=yes|no, expires=, desc=; the value is asked
                          for, not echoed); rm <name>; connect <name>
                          <mcp-url> (prints a link to open); disconnect
                          <name>; reveal <name> on|off; pending;
                          approve|deny [<id>]; log [n]. cred pending: counts
                          on all your agents; cred notify [email|off]: where
                          you are emailed; cred presets: the presets
  clone <id> [to]         clone an agent. Yours: mints to you (or <to>).
                          Someone else's: goes through its fork policy — works
                          iff the seller granted YOUR wallet. Lands offline
  transfer <id> <to>      transfer YOUR agent to another wallet (irreversible;
                          new owner acks + resets to take over the runtime)
  authorizer <id> [a|off] show the agent's fork policy; owner sets a policy
                          contract address to open fork sales, off to close
                          ('standard' = the official policy from /config)
  grant <id> <buyer>      seller: allow <buyer> to fork this agent (standard
                          policy only; a switch — revoke closes it again)
  revoke <id> <buyer>     seller: close the door for <buyer>
  account [topup [dollars]|allow <days>|revoke]
                          the 0G account behind this wallet: its money, what
                          it spends and what AgentDNA may do with it; where
                          there is none it opens one or adds the wallet to
                          yours (questions first; Enter opens nothing).
                          topup adds money by card; allow <days> (1 to 366)
                          permits create, start, stop and delete; revoke
                          ends that — what runs goes on until it is stopped
  allowance [id] [dollars] [from=…]
                          what your agents may spend a month from a 0G
                          account, today on their storage; allowance <id>
                          shows one agent's; allowance <id> <dollars> sets
                          it (a question first; Enter gives nothing)
  storage [id] [open]     where your agents' data is kept, how much and until
                          when; storage <id> open makes an agent's storage
                          account when it has none and prints the line to
                          send to whoever pays; storage offer <storage
                          account id> [dollars] [from=…] offers an allowance
                          for somebody else's agent, storage <id> accept
                          <offer id> takes one
  balance                 prepaid sandbox balance, burn rate, runway
  deposit [og]            fund the prepaid balance (bare: asks how much;
                          Enter cancels)
  withdraw [og]           get prepaid funds back: shows balance + pending,
                          offers to claim matured refunds, then asks how
                          much (more) to withdraw (time-locked)
  ack                     acknowledge the sandbox provider's version (only
                          needed to pay from a deposit; deploy/start/reset
                          do it when it is needed)
  status <id>             one agent's full picture: phase, agentId, sealId,
                          agentSeal, failure reason
  doctor                  check every deploy prerequisite, each failing one
                          with its remedy
  providers               the inference providers this attestor offers
  releases                release notices: what changed, and which of your
                          agents to reset by when
  login [provider]        setup: attestor URL, owner key, each provider's model
                          key (Enter keeps the current value; secrets echo *)
  whoami                  show attestor / wallet / the providers with a model
                          key on this machine / ack status
  help [command|all]      the commands by group; one command's entry; all of
                          them
  quit                    exit (Ctrl-C twice also works; in an agent's
                          session that goes back here first)
At a question a command asks (a value, an amount, a confirmation), Ctrl-C or
Esc cancels it and the command.`;

/** The manager's `help`, fitted to a terminal `width` wide (textfit.ts).
 *  Exported for the tests. */
export function managerHelp(width?: number): string {
  return fitHelp(L1_HELP_FULL, width);
}

/** The manager's commands by group, as `help` lists them. */
const L1_HELP_GROUPS: ReadonlyArray<readonly [string, string]> = [
  ['agents', 'list [--all] [--running] · use [id] · status <id> · deploy · start/stop/reset <id> · retry <id> · settings <id> · cred <id> · clone <id> · transfer <id> <to>'],
  ['others', 'hello <id> · call <id> · rate <id> · authorizer <id> · grant/revoke <id> <buyer>'],
  ['money', 'account [topup [dollars]|allow <days>|revoke] · allowance [id] [dollars] · storage [id] · balance · deposit · withdraw'],
  ['setup', 'login · whoami · ack · doctor · providers · releases · quit'],
];

/** `help`: the commands by group, a group's commands wrapped under it, and how to read one command. Exported for the tests. */
export function managerHelpShort(width?: number): string {
  const w = width ?? 200;
  const lines: string[] = [];
  for (const [group, items] of L1_HELP_GROUPS) {
    fitItems(items, Math.max(24, w - 10)).split('\n').forEach((l, i) => lines.push(`${i ? ' '.repeat(10) : `  ${group.padEnd(8)}`}${l.replace(/^ {2}/, '')}`));
  }
  lines.push('', fitItems('help <command>: what one does · help all: every command', w));
  return lines.join('\n');
}

/** The entries of a full help text for one command (`list`, `/files`): its lines, or null. */
function helpEntries(full: string, cmd: string): string | null {
  const out: string[] = [];
  let on = false;
  for (const l of full.split('\n')) {
    const head = /^ {2}(\S+)/.exec(l);
    // `start/stop/reset` names three; a session command is named with or without its slash.
    if (head) on = head[1].split(/(?<=\w)\//).some((w) => w === cmd || w === `/${cmd}` || `/${w}` === cmd);
    else if (!/^ {3,}\S/.test(l)) on = false;
    if (on) out.push(l);
  }
  return out.length ? out.join('\n') : null;
}

/** `help <command>`: that command's entry (entries) of the full text, null for none. Exported for the tests. */
export function managerHelpFor(cmd: string, width?: number): string | null {
  const e = helpEntries(L1_HELP_FULL, cmd);
  return e ? fitHelp(e, width) : null;
}

/** A session's commands by group, as `/help` lists them. */
const L2_HELP_GROUPS: ReadonlyArray<readonly [string, string]> = [
  ['work', '/tasks · /answer · /proposals · /sessions · /cancel · /steps · /result · /output · /activities · /schedules · /inbox'],
  ['session', '/think · /clear · /compact · /attach · /files · /download'],
  ['agent', '/settings · /cred · /merge · /allowance · /storage · /topup · /balance · /hello  (its identity, data, settings and wallet)'],
  ['runtime', '/start · /stop · /reset · /restart  (its sandbox: these touch every task on it)'],
  ['logs', '/agentlog · /startuplog · /signatures'],
  ['move', '/use [id] · /back · /quit'],
];

/** A session's `/help`: what typing does, the commands by group, and how to read one. Exported for the tests. */
export function sessionHelpShort(width?: number): string {
  const w = width ?? 200;
  const lines = [fitItems('type to chat · Esc stops a turn or a task\'s run · Enter during a turn steers it, Tab queues · Ctrl-O: the files the agent left · Ctrl-T: tool calls in full or one line each', w), ''];
  for (const [group, items] of L2_HELP_GROUPS) {
    fitItems(items, Math.max(24, w - 10)).split('\n').forEach((l, i) => lines.push(`${i ? ' '.repeat(10) : `  ${group.padEnd(8)}`}${l.replace(/^ {2}/, '')}`));
  }
  lines.push('', fitItems('/help <command>: what one does · /help all: everything', w));
  return lines.join('\n');
}

/** Rows of the manager's home: at most this many of the owner's agents. */
const HOME_AGENTS = 8;

/** One of the owner's agents as the manager shows it (the home, the Ctrl-O drawer). */
export interface HomeAgent { agentId: bigint | string | null; sealId: string; phase: string; name: string | null; /** Its container's last report to the attestor (ISO). */ reportAt?: string | null; /** How its storage card stands, as the listing row carries it (null: not read). */ storage?: { state: string; endsAt: number | null } | null }

/** A running agent whose container has not reported for longer than this is shown as quiet: sealed reports every 5 min (its heartbeat), and the attestor calls it stopped only after 15 min and a look at its sandbox. */
const QUIET_AFTER_MS = 7 * 60_000;

/** Minutes since a running agent's container last reported, once past QUIET_AFTER_MS; null otherwise. Exported for the tests. */
export function quietMinutes(phase: string, reportAt: string | null | undefined, now: number = Date.now()): number | null {
  if (phase !== 'running' || !reportAt) return null;
  const at = Date.parse(reportAt);
  if (!Number.isFinite(at) || now - at <= QUIET_AFTER_MS) return null;
  return Math.floor((now - at) / 60_000);
}

/** An agent's phase as a mark and its colour (SGR). */
const PHASE_MARK: Record<string, readonly [string, string]> = { running: ['●', '32'], deploying: ['●', '33'], failed: ['●', '31'], offline: ['○', '31'], stopped: ['○', '90'] };
const PHASE_RANK: Record<string, number> = { running: 0, deploying: 1, failed: 2, stopped: 3, offline: 4 };

/** What `use` takes for an agent: its id, or (before its mint) its sealId. */
function agentRef(r: HomeAgent): string { return r.agentId != null ? String(r.agentId) : r.sealId; }
/** What the manager shows for it: its id, or its sealId's start. */
function agentLabel(r: HomeAgent): string { return r.agentId != null ? String(r.agentId) : `${r.sealId.slice(0, 10)}…`; }

/** The owner's agents in the manager's order: running first, then deploying, failed, stopped, offline; the newest first within each. Exported for the tests. */
export function sortAgents<T extends HomeAgent>(rows: readonly T[]): T[] {
  const n = (r: HomeAgent): number => (r.agentId == null ? Number.MAX_SAFE_INTEGER : Number(r.agentId));
  return [...rows].sort((a, b) => (PHASE_RANK[a.phase] ?? 5) - (PHASE_RANK[b.phase] ?? 5) || n(b) - n(a));
}

/** One agent on one row: its mark (coloured by phase), id, name and phase. Exported for the tests. */
export function agentRow(r: HomeAgent, o: { width: number; colors: boolean; idWidth?: number; now?: number }): string {
  // Running, but its container has gone quiet: said, the mark in yellow.
  const quiet = quietMinutes(r.phase, r.reportAt, o.now);
  const [mark, color] = quiet !== null ? ['●', '33'] : PHASE_MARK[r.phase] ?? ['○', '90'];
  const id = agentLabel(r);
  const idW = Math.max(o.idWidth ?? 0, textCols(id));
  const phase = quiet !== null ? `running · quiet ${quiet} min` : cleanCell(r.phase);
  const pad = (t: string, w: number): string => t + ' '.repeat(Math.max(0, w - textCols(t)));
  const nameW = Math.max(6, Math.min(28, o.width - (2 + idW + 2 + 2 + textCols(phase))));
  const name = fitRow(cleanCell(r.name ?? '') || '(no name)', nameW);
  return `${o.colors ? `\u001b[${color}m${mark}\u001b[0m` : mark} ${pad(id, idW)}  ${pad(name, nameW)}  ${phase}`.replace(/ +$/, '');
}

/** The manager's home: the owner's agents, the running first, at most `max` of them, and how many more. Exported for the tests. */
export function homeRows(rows: readonly HomeAgent[] | null, o: { width: number; colors: boolean; max: number }): string[] {
  if (!rows) return ['your agents: could not read them — `list` tries again'];
  if (!rows.length) return ['no agents yet — `deploy` creates one'];
  const sorted = sortAgents(rows);
  const shown = sorted.slice(0, o.max);
  const running = rows.filter((r) => r.phase === 'running').length;
  const idWidth = Math.max(...shown.map((r) => textCols(agentLabel(r))));
  const head = `your agents (${rows.length}${running ? ` · ${running} running` : ''})`;
  const out = [o.colors ? `\u001b[1m${head}\u001b[0m` : head, ...shown.map((r) => agentRow(r, { ...o, idWidth }))];
  const more = rows.length - shown.length;
  if (more > 0) out.push(o.colors ? `\u001b[2m… ${more} more — list\u001b[0m` : `… ${more} more — list`);
  return out;
}

export interface WalletCardData { nativeWei?: bigint; prepaidWei?: bigint; availableWei?: bigint; burnPerMinWei?: bigint; runwayMin?: number | null; depositRunning?: number; accountRunning?: number; total?: number; accountMicros?: number | null }

export function walletCardView(o: { host: string; wallet: string | null; ack: string; modelKey: boolean; notices: readonly string[]; data: WalletCardData; stale?: boolean; broker?: boolean; agents?: readonly (HomeAgent & { storage?: { state: string; endsAt: number | null } | null })[] | null; now?: number }): InkCard {
  const d = o.data;
  const title = `${o.wallet ? `wallet ${o.wallet.slice(0, 6)}…${o.wallet.slice(-4)}` : 'no wallet'} · ${o.host || 'no attestor'}`;
  let status = 'ready';
  let tone: InkCard['tone'] = 'ok';
  if (!o.host || !o.wallet) { status = 'login'; tone = 'warn'; }
  else if (o.ack === 'ok') status = 'ack ok';
  else if (o.ack === 'ready') status = 'ready';
  else if (o.ack === 'sandbox provider not acknowledged — ack') {
    if (!(o.broker && (d.depositRunning ?? 0) === 0)) { status = 'sandbox provider not acknowledged — ack'; tone = 'warn'; }
  }
  else if (/MISSING/.test(o.ack)) { status = 'trust root not acknowledged — ack'; tone = 'warn'; }
  else if (o.ack) { status = `ack ${o.ack}`; tone = 'idle'; }
  const money: string[] = [];
  if (d.nativeWei !== undefined) money.push(`wallet ${cardOg(d.nativeWei)}`);
  const runwayMin = d.runwayMin ?? null;
  if (d.prepaidWei !== undefined) {
    money.push(`prepaid ${cardOg(d.prepaidWei)}${d.availableWei !== undefined && d.availableWei < d.prepaidWei ? ` (available ${cardOg(d.availableWei)})` : ''}${runwayMin !== null ? ` ≈ ${runwayText(runwayMin)}` : ''}`);
  }
  if (d.accountMicros != null) money.push(`0G account ${dollars(d.accountMicros)}`);
  const alerts: string[] = [];
  const watch = (o.agents ?? []).map((a) => {
    const id = a.agentId != null ? String(a.agentId) : `0x${a.sealId.slice(2, 12)}`;
    const words = a.storage ? storageWatchWords({ id, state: a.storage.state, endsAt: a.storage.endsAt, now: o.now }) : null;
    return words ? { at: a.storage?.endsAt ?? Number.POSITIVE_INFINITY, id, line: `agent ${id}${a.name ? ` · ${a.name}` : ''}: ${words}` } : null;
  }).filter((w): w is { at: number; id: string; line: string } => w !== null)
    .sort((x, y) => x.at - y.at || x.id.localeCompare(y.id));
  for (const w of watch.slice(0, 3)) alerts.push(w.line);
  if (watch.length > 3) alerts.push(`and ${watch.length - 3} more: storage`);
  if (o.stale) alerts.push('the attestor did not answer — balances as last read');
  if (d.availableWei !== undefined && d.availableWei < SPENDABLE_MIN_WEI
    && (!o.broker || (d.depositRunning ?? 0) > 0)) alerts.push(spentAlert(d.prepaidWei, d.availableWei));
  else if (runwayMin !== null && runwayMin < 120) alerts.push(`the prepaid balance lasts about ${runwayText(runwayMin)} more at this rate — deposit`);
  if (o.wallet && o.host && !o.modelKey) alerts.push('no model key — login adds one (deploy and reset need it)');
  alerts.push(...o.notices);
  const none = o.wallet && o.host ? 'balances not read yet' : 'login sets the attestor and your owner key';
  return { title, status, tone, money: money.join(' · ') || none, alerts };
}

async function managerRepl(ctx: CommandContext, ask: (q: string) => Promise<string>, irq: Interrupt): Promise<void> {
  // The environment marker in every prompt: cross-environment mistakes (a
  // config.json pointing at prod while working on dev) are silent otherwise —
  // the banner scrolls away, and a wrong-attestor error reads like a missing
  // agent. Recomputed per prompt, NOT frozen once: `login` can change the
  // attestor mid-session, and a stale label then disagrees with the real
  // backend (the exact confusion this marker exists to prevent).
  // From here on errors and notices name commands as typed at this prompt.
  setSurface('shell');
  const key = ctx.env.privateKey ?? loadKey() ?? undefined;
  // A model key from the environment that names no provider is refused when
  // it is used; the banner only says so.
  let modelKey = '(none)';
  try {
    if (configuredInferenceKey(loadConfig().inferenceProvider ?? '0g-compute')) modelKey = 'set';
  } catch {
    modelKey = '(AGENTDNA_API_KEY is set without AGENTDNA_API_KEY_PROVIDER)';
  }
  const hasApiKey = modelKey === 'set';
  const wallet = key ? await addressOf(key).catch(() => '(malformed key — run `login`)') : null;
  const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
  // On a terminal that can show it, the manager is framed like an agent's
  // session (inkView.ts): its home (the owner's agents) on a screen of its
  // own, the wallet's card pinned above the input, the attestor on it
  // (managerHome, walletCardView). Elsewhere (pipes, AGENTDNA_INK=off, a small
  // terminal) the banner and readline's prompt, with the attestor in it.
  const framed = inkWanted();
  const host = (): string => hostOf(ctx.env.attestorUrl);
  // The owner's agents and the wallet's balances, read for the home and the
  // card: on start, after each command, every minute while the prompt is up.
  const mine: { rows: HomeAgent[] | null; data: WalletCardData; broker: boolean; readAt: number; stale: boolean; reading: Promise<void> | null } = { rows: null, data: {}, broker: false, readAt: 0, stale: false, reading: null };
  const readMine = (): Promise<void> => {
    if (mine.reading) return mine.reading;
    mine.reading = (async () => {
      if (!(ctx.env.privateKey ?? loadKey()) || !ctx.env.attestorUrl) return;
      try {
        const ag = await withWallet(ctx);
        const [rows, est, native, avail, brokered, mine0G] = await Promise.all([
          ag.agent.listMyDeployments(),
          ag.agent.estimateCosts().catch(() => null),
          ag.nativeBalance().catch(() => null),
          availableBalance(ag),
          ag.attestorConfig().then((c) => !!c.sandbox_broker).catch(() => false),
          accountMoney(ag),
        ]);
        rememberMine(rows);
        noteRunning(rows);
        mine.rows = rows.map(homeAgentOf);
        const burn = burnAndRunway(rows, est?.costPerMinWei ?? 0n, avail ?? null);
        mine.broker = brokered;
        mine.data = { nativeWei: native ?? undefined, prepaidWei: est?.prepaidBalanceWei ?? undefined, availableWei: avail ?? undefined, burnPerMinWei: burn.burnPerMin, runwayMin: burn.runway, depositRunning: burn.depositRunning, accountRunning: burn.accountRunning, total: rows.length, ...(mine0G !== undefined ? { accountMicros: mine0G } : {}) };
        mine.stale = false;
      } catch {
        mine.stale = true;
      } finally {
        mine.readAt = Date.now();
        mine.reading = null;
        managerInk?.refresh();
      }
    })();
    return mine.reading;
  };
  if (framed) {
    await openManagerInk(agentsEntered > 0 ? 'clear' : 'start', () => { void readMine(); });
    managerInk?.status('connecting…');
    void readMine();
  } else if (process.stdout.isTTY && !process.env.NO_COLOR) {
    // Pixel splash (the avatar generator's panda) when the terminal can show
    // it; the plain box otherwise (pipes, NO_COLOR, dumb terminals).
    const art = pandaLines();
    const caption = ['', '', '', '   \x1b[1m0G AgentDNA\x1b[0m', '   interactive shell', '', '', ''];
    say('\n');
    art.forEach((l, i) => term(`  ${l}${caption[i] ?? ''}\n`));
    say('\n');
  } else {
    say('\n╭──────────────────────────────────────╮\n');
    say(`│${'   0G AgentDNA — interactive shell'.padEnd(38)}│\n`);
    say('╰──────────────────────────────────────╯\n\n');
  }
  // Ack read and the update hint both hit the attestor; they start before the
  // first await and share ONE wall-clock ceiling (sequential races cost 8s on
  // a hanging attestor). The hint keeps its OWN /config fetch by design — it
  // must work for a keyless user too, where no wallet client exists to share
  // one. A hanging (vs refusing) attestor must not stall the banner.
  let ack = '';
  // The update hint and the release notice print after the banner block,
  // not inside it; `out` wraps what the banner prints at the terminal's width.
  const notices: string[][] = [];
  if (!framed) say(`  attestor   ${ctx.env.attestorUrl ?? '(unset)'}\n`);
  {
    const started = Date.now();
    // Each way the read can fail says which: the attestor did not answer,
    // the chain read failed, or no answer within the banner's 4 s.
    const readAck = key && ctx.env.attestorUrl
      ? withWallet(ctx).then(
          async (ag) => {
            const depositIds = await ag.depositAckAppIds().catch(() => null);
            let allAcked: boolean;
            try {
              ({ allAcked } = await ag.ackStatus());
            } catch {
              return '(could not read it from the chain)';
            }
            if (depositIds !== null) return allAcked ? 'ready' : 'sandbox provider not acknowledged — ack';
            return allAcked ? 'ok' : 'MISSING — run `ack`';
          },
          (e: unknown) => ((e as CliError).code === 'WALLET_REQUIRED' ? '(needs a valid owner key — `login`)' : '(the attestor did not answer)'),
        )
      : Promise.resolve('');
    // The hint is NOT key-gated: a pre-login user with an attestor configured
    // is exactly who may need the newer CLI.
    const hint = updateHint(ctx.env.attestorUrl).catch(() => null);
    // The release notice (releaseNotice.ts) shares the same 4 s window.
    const noticeAbort = new AbortController();
    const noticeDue = dueReleaseNotice(ctx.env, noticeAbort.signal);
    ack = await Promise.race([readAck, new Promise<string>((r) => setTimeout(() => r('(no answer within 4 s)'), 4000).unref())]);
    const left = Math.max(0, 4000 - (Date.now() - started));
    const hinted = await Promise.race([hint, new Promise<null>((r) => setTimeout(() => r(null), left).unref())]);
    // What the attestor wrote (cli_notes, a release's notes and version) is
    // cleaned of escape sequences and control characters before any of it
    // reaches the terminal, framed or not.
    if (hinted) { notices.push(hinted.lines.map(cleanCell)); hinted.shown(); }
    const noticeLeft = Math.max(0, 4000 - (Date.now() - started));
    const due = await Promise.race([noticeDue, new Promise<null>((r) => setTimeout(() => r(null), noticeLeft).unref())]);
    noticeAbort.abort();
    if (due) { notices.push(due.lines.map(cleanCell)); due.shown(); }
  }
  const walletText = wallet ? (wallet.startsWith('0x') ? short(wallet) : wallet) : '(none)';
  // What the card says of the wallet and the model key: as `login` leaves them.
  let cardWallet = wallet && wallet.startsWith('0x') ? wallet : null;
  let cardModelKey = hasApiKey;
  if (!framed) {
    say(`  wallet     ${walletText}\n`);
    say(`  model key  ${modelKey}\n`);
    if (ack) say(`  ack        ${ack}\n`);
    say('\n');
  }
  // On the card: the first line of each notice (the update hint, a release notice); printed whole below.
  const cardNotices = notices.map((lines) => cleanCell(lines[0] ?? '').trim()).filter(Boolean);
  const hello = !ctx.env.attestorUrl || !key
    ? 'first run? type `login` — one guided setup for the attestor + keys'
    : !hasApiKey
      // A model key is only needed for deploy/reset — don't re-onboard a
      // configured user over an optional item (feedback.md F8).
      ? '`help` commands · `use <id>` chat · (no model key — `login` adds one when you deploy)'
      : '`help` commands · `use <id>` chat · Esc interrupts a turn';
  /** The manager's view comes up (on start, back from an agent): the card, and the home on a screen of its own. */
  const showHome = async (): Promise<void> => {
    if (!managerInk) return;
    const scr = managerInk;
    scr.context = {
      agent: () => 'manager',
      counts: () => (mine.data.total !== undefined ? `${(mine.data.depositRunning ?? 0) + (mine.data.accountRunning ?? 0)} of ${mine.data.total} running` : ''),
      card: () => walletCardView({ host: host(), wallet: cardWallet, ack, modelKey: cardModelKey, notices: cardNotices, data: mine.data, stale: mine.stale, broker: mine.broker, agents: mine.rows }),
      keys: () => 'Tab completes · help · Ctrl-O picks an agent',
      commands: () => L1_WORDS,
    };
    scr.status('reading your agents…');
    await Promise.race([mine.rows && Date.now() - mine.readAt < 3000 ? undefined : readMine(), new Promise((r) => setTimeout(r, 8000).unref())]);
    scr.status(null);
    const paint = { width: scr.rowWidth(), colors: !process.env.NO_COLOR };
    const b = (t: string): string => (paint.colors ? `\u001b[1m${t}\u001b[0m` : t);
    // Who and where (the wallet, the attestor, the trust root, a missing model key) are on the card.
    scr.block([`${b('0G AgentDNA')} · interactive shell`]);
    for (const lines of notices) scr.block(lines);
    if (!ctx.env.attestorUrl || !key || !hasApiKey) scr.block([hello]);
    else scr.block(homeRows(mine.rows, { ...paint, max: HOME_AGENTS }));
  };
  if (framed && managerInk) {
    await showHome();
  } else {
    for (const lines of notices) {
      for (const l of lines) say(`  ${l}\n`);
      say('\n');
    }
    say(`  ${hello}\n\n`);
  }
  // Prefill the completion id cache in the background: without it, `use
  // <Tab>` is dead until the first list/balance/agent op of the session.
  // Fire-and-forget — a slow attestor costs the completions, never the prompt.
  if (key && ctx.env.attestorUrl) {
    if (!framed) void readMine();
    withWallet(ctx).then((ag) => prefetchModelIds(ag)).catch(() => { /* completions only */ });
  }
  /** Your agents in a drawer over the input (Ctrl-O, a bare `use`): the one taken, or null. */
  const pickAgent = (): Promise<string | null> => {
    if (!managerInk) return Promise.resolve(null);
    if (!mine.rows || Date.now() - mine.readAt > 10_000) void readMine();
    return agentDrawer(managerInk, { rows: () => mine.rows, note: () => (mine.reading && !mine.rows ? 'reading…' : mine.stale ? 'the attestor did not answer' : '') });
  };
  // While a command runs the keyboard is set aside (keysAside): a key typed
  // during a transaction or a wait is neither echoed into the output nor
  // kept as the start of the next command; a question the command asks
  // takes keys as usual. Given back before each prompt.
  let keysBackAtPrompt: (() => void) | null = null;
  const baseAsk = ask;
  /** Commands that one before them asked for (an allowance: stop, then start); one that fails drops the rest. */
  let follow: string[] = [];
  /** An agent that a start or a reset brought up: its session opens, as after a deploy. Lines that come from a pipe were
   *  written for the manager, so there it is only said. */
  const runs = (agentId: string): void => {
    if (process.stdin.isTTY) { out('running\n'); follow = [`use ${agentId}`]; } else out(`running — enter with: use ${agentId}\n`);
  };
  for (;;) {
    keysBackAtPrompt?.();
    keysBackAtPrompt = null;
    activeCompletions = L1_WORDS;
    activeArgs = L1_ARGS;
    sessionSealId = null;
    // Back from an agent: the manager's view again, on a new screen.
    if (framed && !managerInk) {
      await openManagerInk('clear', () => { void readMine(); });
      await showHome();
    }
    ask = managerInk?.ask ?? baseAsk;
    // The card after a command (a deposit, a start): read again.
    if (managerInk && Date.now() - mine.readAt > 3000) void readMine();
    let line: string;
    const next = follow.shift();
    try {
      if (next !== undefined) {
        line = next;
      } else if (managerInk) {
        const scr = managerInk;
        onCtrlO = () => { void pickAgent().then((id) => { if (id && managerInk === scr) scr.submit(`use ${id}`); }); };
        scr.endRun();
        line = (await scr.ask.message!(INK_PROMPT)).text.trim();
      } else {
        line = (await ((ask as Ask).main ?? ask)(`\n0g-agentdna [${host()}]> `)).trim();
      }
    } catch (e) {
      // The input closed (Ctrl-D): the view goes first, the terminal is the shell's again.
      await closeManagerInk();
      throw e;
    } finally {
      onCtrlO = null;
    }
    // Under the framed view a bare Enter reads the card again (it shows the account).
    if (!line && managerInk) { void readMine(); continue; }
    // Bare Enter refreshes the account status — the L1 analog of L2's
    // bare-Enter agent refresh.
    // Quote-aware, so a value with a space in it (`settings 286
    // others='{"a": 1}'`) survives the way it does in a real shell.
    const [cmd, ...args] = line ? tokenize(line) : ['whoami'];
    setAgentAtHand(['cred', 'settings', 'start', 'reset', 'retry'].includes(cmd) ? args[0] ?? null : null);
    if (cmd !== 'quit' && cmd !== 'exit') keysBackAtPrompt = keysAside();
    try {
      if (cmd === 'quit' || cmd === 'exit') { await closeManagerInk(); return; }
      if (cmd === 'help') {
        // By group; one command's entry; every one.
        const topic = args[0];
        const w = termWidth();
        if (!topic) say(`${managerHelpShort(w)}\n`);
        else if (topic === 'all') say(`${managerHelp(w)}\n`);
        else {
          const one = managerHelpFor(topic, w);
          say(one ? `${one}\n` : `no command ${cleanCell(topic)} — \`help\` lists them\n`);
        }
        continue;
      }

      if (cmd === 'login' || cmd === 'config') {
        // Guided setup. The attestor URL is required; the owner key is
        // needed to manage agents; model keys are optional (creating or
        // resetting an agent asks for the one its provider needs, as do
        // `cred set model` and a settings switch, cli/modelkey.ts). Enter
        // keeps a value or skips an unset one; a typed value replaces it.
        // Secrets masked. `login <provider>` asks that provider's key only.
        // Each answer is checked before it is saved — the URL must be an
        // attestor that answers, the key a private key — and asked again
        // until it passes or is skipped. A step left with Ctrl-C or Esc saves
        // nothing; the steps finished before it stay saved, and the
        // cancellation says which.
        const only = args[0];
        const saved: string[] = [];
        let withKey: string[] = [];
        let preferred = loadConfig().inferenceProvider ?? '0g-compute';
        try {
          if (!only) {
            const knownUrl = 'https://agentdna.0g.ai';
            for (;;) {
              const url = (await ask(`attestor URL (required) [${ctx.env.attestorUrl ?? `unset — Enter takes ${knownUrl}`}]: `)).trim().replace(/\/+$/, '');
              const typed = url || (ctx.env.attestorUrl ? '' : knownUrl);
              if (!typed) break;
              const problem = await probeAttestor(typed);
              if (problem) {
                say(`  ${cleanCell(typed)}: ${problem} — try again${ctx.env.attestorUrl ? ' (Enter keeps the current one)' : ''}\n`);
                continue;
              }
              saveConfig({ attestorUrl: typed });
              ctx.env.attestorUrl = typed;
              ctx.env.attestorUrlSource = 'file';
              saved.push('the attestor URL');
              break;
            }
            const hasKey = !!(ctx.env.privateKey ?? loadKey());
            for (;;) {
              const typed = (await askSecret(ask, `owner private key (needed to manage your agents) [${hasKey ? 'set — Enter keeps' : 'unset — Enter skips'}]: `)).trim();
              if (!typed) break;
              // Cache what was SAVED, not what was typed — normalizeKey adds
              // the optional 0x, and a raw un-prefixed value in ctx.env makes
              // every later command see a "malformed" key until restart.
              const k = normalizeKey(typed);
              if (!k) {
                say('  not a private key (64 hex, 0x optional) — try again, or Enter to skip\n');
                continue;
              }
              saveKey(k);
              ctx.env.privateKey = k;
              ctx.env.privateKeySource = 'file';
              saved.push('the owner key');
              cardWallet = await addressOf(k);
              mine.rows = null;
              mine.data = {};
              say(`  wallet ${cardWallet}\n`);
              break;
            }
          }

          knownProviders = listInferenceProviders();
          if (ctx.env.attestorUrl) {
            try {
              const client = await buildClient(ctx.env);
              knownProviders = await client.agent.refreshProviders();
            } catch (e) {
              say(`  (${explainError(e).message} — the providers below are the built-in list)\n`);
            }
          }
          if (only && !knownProviders.some((provider) => provider.id === only)) {
            throw new CliError('BAD_FLAG', `unknown inference provider: ${only}`, { remedy: `one of: ${knownProviders.map((p) => p.id).join(', ')}` });
          }
          if (!only) say('model keys (optional: deploy and reset ask for the one they need)\n');
          for (const id of only ? [only] : knownProviders.map((provider) => provider.id)) {
            const has = !!configuredInferenceKey(id);
            const api = (await askSecret(ask, `  ${id} key [${has ? 'set — Enter keeps' : 'unset — Enter skips'}]: `)).trim();
            if (api) { saveApiKey(id, api); saved.push(`the ${id} key`); }
          }
          withKey = knownProviders.map((provider) => provider.id).filter((id) => configuredInferenceKey(id));
          cardModelKey = withKey.length > 0;
          if (!only) {
            // New agents default to a provider there is a key for.
            if (withKey.length > 1) preferred = await pickInferenceProvider(ask, withKey.includes(preferred) ? preferred : withKey[0], withKey, 'default provider for new agents');
            else if (withKey.length === 1) preferred = withKey[0];
            saveConfig({ inferenceProvider: preferred });
          }
        } catch (e) {
          if (isCancelled(e) && saved.length) {
            say(`cancelled — ${saved.join(', ')} ${saved.length === 1 ? 'was' : 'were'} saved before it; the rest is as it was\n`);
            continue;
          }
          throw e;
        }
        say(`saved to ${configPaths().dir} (credentials chmod 600)\n`);
        say(`  attestor    ${ctx.env.attestorUrl ?? '(unset)'}\n`);
        say(`  owner key   ${ctx.env.privateKey ?? loadKey() ? 'set' : '(none — needed to manage your agents)'}\n`);
        if (ctx.env.privateKey ?? loadKey()) {
          try {
            const ag = await buildClient(ctx.env, { withWallet: true });
            const key = ctx.env.privateKey ?? loadKey();
            const walletAddr = await addressOf(key!).catch(() => null);
            const [native, mine0G, avail, agents] = await Promise.all([
              ag.nativeBalance().catch(() => null),
              accountMoney(ag),
              availableBalance(ag).catch(() => null),
              ag.agent.listMyDeployments().then((r) => r.length, () => null),
            ]);
            if (walletAddr && native !== null) say(`  wallet      ${walletAddr} holds ${og(native)}\n`);
            if (mine0G !== undefined) say(`  0G account  ${mine0G === null ? 'none yet' : dollars(mine0G)}\n`);
            if (avail !== null) say(`  deposit     ${og(avail)} prepaid\n`);
            if (agents !== null) say(`  next        ${agents === 0 ? 'deploy starts your first agent' : 'list shows your agents'}\n`);
          } catch { /* reads that fail leave their line out */ }
        }
        for (const row of labelled('providers', 12, providerKeyRows(preferred, knownProviders.map((p) => p.id), (id) => !!configuredInferenceKey(id)))) say(`  ${row}\n`);
        // Re-seed the startup-time caches that were filled from the OLD
        // attestor or wallet: without this, Tab completion keeps offering the
        // previous environment's (or wallet's — listMyDeployments is
        // per-wallet) agent ids and model names until the next `list` (same
        // root cause as the prompt marker — a login mid-session leaves
        // startup-seeded state stale). Best-effort, completion-only.
        if (ctx.env.privateKey) {
          withWallet(ctx).then((ag) => {
            ag.agent.listMyDeployments().then(rememberMine).catch(() => { /* completions only */ });
            prefetchModelIds(ag);
          }).catch(() => { /* completions only */ });
        }
        continue;
      }

      if (cmd === 'storage' || cmd === 'allowance') {
        const ag = await withWallet(ctx);
        const wallet = await payingWallet(ctx.env.privateKey);
        await (cmd === 'allowance' ? allowanceOp : storageOp)({
          ag, ask, say,
          findRow: async (ref) => (await findAgentRow(ag, ref)) ?? null,
          ...(wallet ? { wallet } : {}),
          signsIn: async () => signsInToAccount(await accountIoOf(ag, ctx, ask, irq)),
          accountServiceFromEnv,
          run: (lines) => { follow = lines; },
        }, args);
        continue;
      }

      if (cmd === 'account') {
        if (args.length > 2) { say('usage: account [topup [dollars]|allow <days>|revoke]\n'); continue; }
        const ag = await withWallet(ctx);
        const attestorUrl = requireAttestorUrl(ctx.env);
        if (!(await brokerOf(ag))) { say('this attestor takes no 0G account\n'); continue; }
        const sub = args[0] ?? '';
        if (sub === '' || sub === 'topup') {
          let amountMicros: number | undefined;
          try {
            if (args[1] !== undefined) amountMicros = addedMicros(args[1]);
          } catch (e) {
            say(`"${cleanCell(args[1])}": ${(e as Error).message}\n`); continue;
          }
          const io = await accountIoOf(ag, ctx, ask, irq);
          const behind = await accountBehind(io, { ask: true });
          if (behind.kind === 'none') { say('this wallet has no 0G account\n'); continue; }
          if (behind.kind === 'unreadable') say('the 0G account behind this wallet could not be read — try again in a minute\n');
          if (sub === 'topup') {
            if (behind.kind !== 'account') continue;
            const added = await topUp(io, {
              account: behind.account,
              ...(behind.session !== undefined ? { session: behind.session } : {}),
              ...(amountMicros !== undefined ? { amountMicros } : {}),
            });
            if (added === 'cancelled') say('no money added\n');
            continue;
          }
          if (behind.kind === 'account') {
            const a = behind.account;
            say(`0G account   ${a.accountId}\n`);
            const may = a.leftMicros !== null ? dollars(a.leftMicros) : null;
            if (a.balanceMicros !== null) say(`money        ${dollars(a.balanceMicros)}${may !== null ? ` (sandboxes may use ${may} of it now)` : ''}\n`);
            else if (may !== null) say(`money        ${may}\n`);
            if (a.spentTodayMicros > 0 || a.spentMonthMicros > 0) {
              say(`spent        ${dollars(a.spentTodayMicros)} today, ${dollars(a.spentMonthMicros)} this month${a.runningHourlyMicros > 0 ? `; now ${usdPerHour(a.runningHourlyMicros)}` : ''}\n`);
            }
          }
          const st = await ag.sandboxGrant.status(undefined, { payFrom: '0g-account' }).catch(() => null);
          const g = st?.grant ?? null;
          if (g) say(`permission   ${g.actions.join(', ')} — until ${momentWords(g.valid_until)}\n`);
          else if (behind.kind === 'account') say(`permission   ${st ? 'nothing — `account allow <days>` grants it' : 'could not be read'}\n`);
          continue;
        }
        if (sub === 'allow') {
          if (!args[1]) { say('usage: account allow <days>\n'); continue; }
          const nowSec = Math.floor(Date.now() / 1000);
          let validUntil: number;
          try {
            validUntil = accountDaysToValidUntil(Number(args[1]), nowSec);
          } catch (e) {
            say(`${(e as Error).message}\n`); continue;
          }
          await ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'start', 'stop', 'delete'], validUntil });
          say(`granted until ${new Date(validUntil * 1000).toLocaleString()} — AgentDNA may create, start, stop and delete sandboxes paid by this 0G account\n`);
          continue;
        }
        if (sub === 'revoke') {
          await ag.sandboxGrant.revoke({ payFrom: '0g-account' });
          say('revoked — what runs now goes on until it is stopped; nothing new is created\n');
          continue;
        }
        say('usage: account [topup [dollars]|allow <days>|revoke]\n');
        continue;
      }

      if (cmd === 'balance') {
        // Account-level view: prepaid sandbox balance, the burn rate implied
        // by how many of this wallet's agents are running, and the runway.
        const ag = await withWallet(ctx);
        let effErr: string | null = null;
        const [est, rows, detail, eff] = await Promise.all([
          ag.agent.estimateCosts(),
          ag.agent.listMyDeployments(),
          ag.getBalanceDetail().catch(() => null),
          ag.getEffectiveBalance().catch((e: Error) => { effErr = e.message; return null; }),
        ]);
        rememberMine(rows);
        // On what can be spent (the available balance) when the provider says it.
        const spendable = eff ? eff.availableWei : est.prepaidBalanceWei;
        const { depositRunning, accountRunning, burnPerMin, runway } = burnAndRunway(rows, est.costPerMinWei, spendable == null ? null : spendable);
        moneyBlock(est.prepaidBalanceWei, eff, effErr);
        if (detail && detail.pendingRefund > 0n) {
          say(`pending refund  ${og(detail.pendingRefund)} (unlocks ${new Date(Number(detail.refundUnlockAt) * 1000).toLocaleString()} — claim with \`withdraw\`)\n`);
        }
        const accountLine = accountAgentsPriceLine(rows);
        if (accountLine) say(`${accountLine}\n`);
        say(`running         ${depositRunning} agent${depositRunning === 1 ? '' : 's'} × ${og(est.costPerMinWei)}/min = ${og(burnPerMin)}/min\n`);
        say(`runway          ${runway == null ? (depositRunning === 0 ? 'nothing running' : 'n/a') : runway === 0 ? 'none — nothing left to spend; sandboxes can be stopped until you deposit' : `about ${runwayText(runway)}`}\n`);
        say('`deposit [OG]` adds funds · `withdraw [OG]` takes them back\n');
        continue;
      }

      if (cmd === 'deposit') {
        if (args.length > 1) { say('usage: deposit [amount OG]\n'); continue; }
        // The amount is checked before any transaction: a positive number
        // of OG, within what the wallet holds.
        if (args[0]) parseOgAmount(args[0]);
        const ag = await withWallet(ctx);
        // A money question has no default: Enter cancels it.
        const amountWei = args[0] ? parseOgAmount(args[0]) : await askAmount(ask, 'deposit how much OG? [Enter cancels]: ');
        if (amountWei === null) { say('deposit cancelled\n'); continue; }
        const native = await ag.nativeBalance().catch(() => null);
        if (native != null && native <= amountWei) {
          say(`the wallet holds ${og(native)} — not enough for ${ogAmount(amountWei)} OG plus gas\n`);
          continue;
        }
        const tx = await ag.deposit({ amountWei });
        await ag.waitForTransaction(tx);
        say(`deposited ${ogAmount(amountWei)} OG to the prepaid sandbox balance (tx ${tx})\n`);
        continue;
      }

      if (cmd === 'withdraw') {
        // Two-step by contract design: requestRefund moves funds into a
        // time-locked pending pot; withdrawRefund claims it after the lock.
        // `withdraw <og>` starts one, bare `withdraw` claims (or reports the
        // lock) — the pending state decides which step the user is on.
        if (args.length > 1) { say('usage: withdraw [amount OG]\n'); continue; }
        if (args[0]) parseOgAmount(args[0]);
        const ag = await withWallet(ctx);
        const d = await ag.getBalanceDetail();
        const unlockMs = Number(d.refundUnlockAt) * 1000;
        let pending = d.pendingRefund;
        let claimed = false;
        // Status first: spendable, the pending pot (one per provider — the
        // contract holds a single pot, not a list) and its lock state.
        say(`spendable : ${og(d.balance)}\n`);
        say(`pending   : ${pending > 0n ? `${og(pending)} ${Date.now() >= unlockMs ? '(unlocked — claimable now)' : `(locked until ${new Date(unlockMs).toLocaleString()})`}` : '(none)'}\n`);
        // Matured funds are offered FIRST: requestRefund re-absorbs the pot
        // and re-locks it, so requesting before claiming would freeze money
        // that was already free.
        if (pending > 0n && Date.now() >= unlockMs) {
          // A money question never acts on a bare Enter.
          const yn = (await ask(`claim ${og(pending)} to your wallet now? [y/N]: `)).trim().toLowerCase();
          if (yn === 'y' || yn === 'yes') {
            const tx = await ag.withdrawRefund();
            await ag.waitForTransaction(tx);
            say(`withdrew ${og(pending)} to your wallet (tx ${tx})\n`);
            pending = 0n;
            claimed = true;
          }
        }
        // Then the request. The amount asked is the INCREMENT, drawn from the
        // spendable balance — the contract itself only takes a new total
        // (re-absorbing the pot, restarting the lock), so we submit
        // pending + amount on the user's behalf.
        if (!args[0] && pending > 0n) say(`a new request joins the pending ${og(pending)} and restarts its time lock\n`);
        // The most it can be is the spendable line just above.
        const amountWei = args[0] ? parseOgAmount(args[0]) : await askAmount(ask, 'withdraw how much OG? [Enter cancels]: ');
        if (amountWei === null) { say(claimed ? 'no further withdrawal requested\n' : 'withdraw cancelled\n'); continue; }
        if (amountWei > d.balance) { say(`only ${og(d.balance)} spendable — cannot withdraw ${ogAmount(amountWei)} OG\n`); continue; }
        // The bare form's question says a request restarts the pending lock;
        // with the amount given as an argument, ask before restarting it.
        if (args[0] && pending > 0n) {
          const yn = (await ask(`${ogAmount(amountWei)} OG joins the pending ${og(pending)}; its lock restarts — proceed? [y/N]: `)).trim().toLowerCase();
          if (yn !== 'y' && yn !== 'yes') { say('withdraw cancelled — the pending refund and its lock are unchanged\n'); continue; }
        }
        const tx = await ag.requestRefund({ amountWei: amountWei + pending });
        await ag.waitForTransaction(tx);
        const after = await ag.getBalanceDetail();
        if (pending > 0n) say(`pending refund: ${og(pending)} → ${og(after.pendingRefund)} (lock restarted)\n`);
        else say(`${ogAmount(amountWei)} OG moved to pending refund (tx ${tx})\n`);
        say(`unlocks ${new Date(Number(after.refundUnlockAt) * 1000).toLocaleString()} — claim then with a bare \`withdraw\`\n`);
        continue;
      }

      if (cmd === 'whoami') {
        // The platform's provider list as of now: the startup refresh is
        // fire-and-forget and may not have landed. Unreachable → the cached
        // list (the trust root line reports the attestor).
        const listed = ctx.env.attestorUrl
          ? buildClient(ctx.env).then((c) => c.agent.refreshProviders()).then((p) => { knownProviders = p; }, () => undefined)
          : Promise.resolve();
        out(`attestor    ${ctx.env.attestorUrl ?? '(unset — run `login`)'}\n`);
        const key = ctx.env.privateKey ?? loadKey() ?? undefined;
        out(`wallet      ${key ? await addressOf(key).catch(() => '(malformed key — run `login`)') : '(no key — run `login`)'}\n`);
        // Every provider the platform lists and whether this machine has a
        // model key for it as deploy finds one (an environment variable
        // counts). Never a key's value.
        await listed;
        const dflt = loadConfig().inferenceProvider ?? '0g-compute';
        for (const row of labelled('providers', 12, providerKeyRows(dflt, knownProviders.map((p) => p.id), (id) => !!configuredInferenceKey(id)))) out(`${row}\n`);
        if (key && ctx.env.attestorUrl) {
          const ag2 = await withWallet(ctx);
          const brokered = await ag2.attestorConfig().then((c) => !!c.sandbox_broker).catch(() => false);
          const depositIds = await ag2.depositAckAppIds().catch(() => null);
          const [ackRes, dRes, eff, accAckRes, grantRes] = await Promise.all([
            ag2.ackStatus().then((r) => ({ ok: true as const, r })).catch((e: Error) => ({ ok: false as const, e })),
            ag2.getBalanceDetail().then((r) => ({ ok: true as const, r })).catch((e: Error) => ({ ok: false as const, e })),
            ag2.getEffectiveBalance().catch(() => null),
            brokered && depositIds === null ? ag2.ackStatus(undefined, { payFrom: '0g-account' }).then((r) => ({ ok: true as const, r })).catch((e: Error) => ({ ok: false as const, e })) : Promise.resolve(null),
            brokered ? ag2.sandboxGrant.status(undefined, { payFrom: '0g-account' }).then((r) => ({ ok: true as const, r })).catch((e: Error) => ({ ok: false as const, e })) : Promise.resolve(null),
          ]);
          if (depositIds !== null) {
            if (ackRes.ok) {
              const { allAcked, missing } = ackRes.r;
              if (!allAcked) out(`deposit way  the sandbox provider's version is not acknowledged (${missing.join(', ')}) — run \`ack\`\n`);
            } else {
              out(`deposit way  (could not be read: ${cleanCell(explainError(ackRes.e).message)})\n`);
            }
          } else if (!brokered) {
            if (ackRes.ok) {
              const { allAcked, missing } = ackRes.r;
              out(`trust root  ${allAcked ? 'acknowledged' : `missing ${missing.join(', ')} — run \`ack\``}\n`);
            } else {
              out(`trust root  (could not be read: ${cleanCell(explainError(ackRes.e).message)})\n`);
            }
          } else if (accAckRes?.ok) {
            const { allAcked, missing } = accAckRes.r;
            const depositOnly = ackRes.ok && !ackRes.r.allAcked ? ` (deposit: missing ${ackRes.r.missing.join(', ')} — run \`ack\`)` : '';
            out(`trust root  ${allAcked ? `acknowledged${depositOnly}` : `missing ${missing.join(', ')} — run \`ack\`${depositOnly}`}\n`);
          } else {
            out(`trust root  (could not be read: ${cleanCell(explainError((accAckRes as { ok: false; e: Error } | null)?.e ?? new Error('no answer')).message)})\n`);
          }
          if (brokered) {
            if (grantRes?.ok) {
              const st = grantRes.r;
              if (grantCoversAction(st, 'create', Math.floor(Date.now() / 1000))) {
                out(`0G account  allowed until ${new Date((st.grant?.valid_until ?? 0) * 1000).toLocaleString()}: ${(st.grant?.actions ?? []).join(', ')}\n`);
              } else {
                out('0G account  nothing allowed — account allow <days> allows it\n');
              }
            } else {
              out(`0G account  (could not be read: ${cleanCell(explainError((grantRes as { ok: false; e: Error } | null)?.e ?? new Error('no answer')).message)})\n`);
            }
          }
          try {
            if (!dRes.ok) throw dRes.e;
            const d = dRes.r;
            const effNote = eff && eff.availableWei < eff.balanceWei
              ? ` — available ${og(eff.availableWei)} (${og(eff.outstandingDebtWei + eff.pendingSettlementWei + eff.reservedWei)} owed or queued)`
              : '';
            out(`balance     ${og(d.balance)} prepaid${d.pendingRefund > 0n ? ` (+${og(d.pendingRefund)} pending refund)` : ''}${effNote}\n`);
          } catch { /* serving not configured — skip the line */ }
        } else {
          // Degrade like the other lines instead of silently omitting the
          // fourth one (feedback.md F7).
          out(`trust root  ${key ? '(needs an attestor URL — run `login`)' : '(needs a wallet — run `login`)'}\n`);
        }
        continue;
      }

      if (cmd === 'ack') {

        const ag = await withWallet(ctx);
        const [depositIds, cfg] = await Promise.all([
          ag.depositAckAppIds().catch(() => null),
          ag.attestorConfig().catch(() => null),
        ]);
        const { allAcked, missing } = await ag.ackStatus();
        if (allAcked) { say(depositIds !== null ? 'nothing to acknowledge\n' : 'trust root already acknowledged — nothing to do\n'); continue; }
        if (depositIds !== null && cfg?.sandbox_broker) say('only who pays from a deposit needs this\n');
        say(`acknowledging: ${missing.join(', ')}\n`);
        const tx = await ag.ack();
        if (tx) { say(`acknowledging the trust root (tx ${tx}, waiting…)\n`); await ag.waitForTransaction(tx); }
        say('acknowledged\n');
        continue;
      }

      if (cmd === 'list') {
        // Your agents by default (the owner-signed listing, the running
        // first); --all: the public listing, every agent on this attestor,
        // yours marked. Minted rows carry owner (chain-public via ownerOf);
        // "mine" marks still come from the owner-signed listing so unminted
        // rows attribute correctly too. --mine is the default's old name.
        // --running: of those, the running ones only.
        const extra = args.filter((a) => !['--mine', 'mine', '--all', 'all', '--running', 'running'].includes(a));
        if (extra.length) {
          say(/^(?:\d+|0x[0-9a-fA-F]{8,64})$/.test(extra[0])
            ? `usage: list [--all] [--running] — one agent's details: status ${cleanCell(extra[0])}\n`
            : 'usage: list [--all] [--running]\n');
          continue;
        }
        const runningOnly = args.includes('--running') || args.includes('running');
        const isRunning = (r: { phase: string }): boolean => r.phase === 'running';
        let key = ctx.env.privateKey ?? loadKey() ?? undefined;
        let ag: AgenticID;
        try {
          ag = key ? await withWallet(ctx) : await clientFor(ctx, false);
        } catch (e) {
          // A malformed key must not block a PUBLIC listing — warn, go
          // walletless. Anything else (no attestor, no answer) is the error.
          if ((e as CliError).code !== 'WALLET_REQUIRED') throw e;
          say(`warning: ${(e as CliError).message} — listing without ownership marks\n`);
          key = undefined;
          ag = await clientFor(ctx, false);
        }
        let mineOnly = !(args.includes('--all') || args.includes('all'));
        // No wallet: no agents of yours to list — every agent, said so.
        if (mineOnly && !key) { say('(no owner key: every agent on this attestor — `login` to see yours)\n'); mineOnly = false; }
        // The two listings are independent — fetch them in parallel. The
        // owner-signed rows carry `owner` for UNMINTED rows too (the public
        // tier shows it only once minted); keyed by sealId for the table.
        const [rows, myRows] = await Promise.all([
          ag.agent.listDeployments(),
          key
            ? ag.agent.listMyDeployments().catch(() => null)
            : Promise.resolve(null),
        ]);
        const mine = myRows ? new Map(myRows.map((r) => [r.sealId, r])) : null;
        // A failed owner listing must not read as an empty wallet (F2): with
        // --mine it aborts with the reason; without, fall back unmarked.
        if (key && !mine) {
          if (mineOnly) { say('could not fetch your owner-signed listing — try again or check the attestor\n'); continue; }
          say('warning: owner listing unavailable — showing unmarked rows\n');
        }
        const yours = mineOnly ? sortAgents(rows.filter((r) => mine?.has(r.sealId))) : rows;
        const shown = runningOnly ? yours.filter(isRunning) : yours;
        // What the view leaves out, to say under it: the running agents of
        // others (with --running), every agent of others (without).
        const others = mineOnly ? (runningOnly ? rows.filter(isRunning) : rows).length - shown.length : 0;
        const otherNote = runningOnly ? `${others} running on this attestor, not yours — list --all --running` : `${others} on this attestor, not yours — list --all`;
        if (!shown.length) {
          if (!runningOnly) out(mineOnly ? `no agents owned by this wallet here${rows.length ? ` (${rows.length} on this attestor — list --all)` : ''}\n` : 'no agents on this attestor\n');
          else if (mineOnly) out(`none of your agents is running${yours.length ? ` (${yours.length} of yours — list)` : ''}${others ? ` · ${otherNote}` : ''}\n`);
          else out(`no agent is running on this attestor${rows.length ? ` (${rows.length} in all — list --all)` : ''}\n`);
          continue;
        }
        // From the full public listing, as in `list`: a --mine view must not
        // strip the annotation off a child whose parent it hides.
        const sealToAgent = sealToAgentMap(rows);
        // The owner tier carries owner and agentSeal for UNMINTED rows too.
        const merged = shown.map((r) => {
          const own = mine?.get(r.sealId);
          return { row: { ...r, agentSeal: own?.agentSeal ?? r.agentSeal }, owner: own?.owner ?? r.owner, mark: own && !mineOnly ? '*' : ' ' };
        });
        const layout = listLayout(termWidth(), 2, ownerColumnWidth(merged.map((m) => m.owner), sealToAgent));
        out(renderListHeader(layout));
        for (const m of merged) out(renderListRow(m.row, m.owner, m.mark, sealToAgent, layout));
        for (const m of merged) {
          const lr = m.row.lastRefused;
          if (lr) say(`⚠ agent ${m.row.agentId ?? '…'}: the last ${lr.request} was refused: ${lr.reason}\n`);
        }
        if (mine && !mineOnly) say(`(* = owned by your wallet · \`${runningOnly ? 'list --running' : 'list'}\` alone lists only them)\n`);
        else if (others > 0) say(`(${others} more ${otherNote.replace(/^\d+ /, '')})\n`);
        continue;
      }

      if (cmd === 'stop' || cmd === 'start' || cmd === 'reset') {
        // Manager-level lifecycle: a start and a reset end in the agent's session, a stop stays here.
        if (!args[0]) { say(`usage: ${cmd} <agentId|sealId>${cmd === 'reset' ? ' [pay=0g-account|deposit]' : ''}\n`); continue; }
        const ag = await withWallet(ctx);
        const attestorUrl = requireAttestorUrl(ctx.env);
        const given = wayGiven(args[1]);
        const known = cmd === 'stop' ? undefined : ownAgentNamed(args[0]);
        const guess = known && cmd !== 'stop' ? askAhead(ag, cmd, known, given) : undefined;
        const row = await myRowForLifecycle(ag, args[0]);
        // Still deploying (minted or not): the deploy brings it up itself;
        // start/reset would act on a container that is not there yet.
        if (row.phase === 'deploying' && cmd !== 'stop') {
          say(`agent ${row.agentId} is still deploying — \`list\` shows when it is up\n`);
          continue;
        }
        // No agentId: its deploy failed before the mint — retry resumes it.
        if (!row.minted && cmd !== 'stop') {
          say(`agent ${row.agentId} has no agentId — its deploy stopped before the mint; resume it with: retry ${row.agentId}\n`);
          continue;
        }
        if (cmd === 'stop') {
          if (row.phase !== 'running' || !row.sandboxId) { say(`agent ${row.agentId} is ${row.phase} — nothing to stop\n`); continue; }
          say(`stopping agent ${row.agentId}…\n`);
          try {
            const r = await waitStopInterruptible(irq, (signal) => ag.agent.stop(row.sealId, row.sandboxId, { wait: 'stopped', signal }));
            if (r?.phase !== 'stopped') follow = [];
            if (r == null) continue;
            say(`${stopEndedText(row.agentId, r.phase)}\n`);
            continue;
          } catch (e) {
            follow = [];
            if (e instanceof StopRefusedError) { say(stopRefusedText(row.agentId, e.reason, `run \`stop ${row.agentId}\` again`)); continue; }
            if (e instanceof StopTimedOutError) { say(stopRefusedText(row.agentId, null, '`list` shows when it is through')); continue; }
            throw e;
          }
        }
        const guessed = await guess;
        const wayNow = given ?? (row.sandboxId ? row.payFrom ?? 'deposit' : guessed?.way);
        const asked = guessed && guessed.way === wayNow && known?.sealId === row.sealId ? guessed : await askAhead(ag, cmd, row, given);
        if (cmd === 'start') {
          if (row.phase === 'running') { say(`agent ${row.agentId} is already running\n`); continue; }
          const pay = args[1] !== undefined ? parsePayArg(args[1]) : null;
          if (row.sandboxId) {
            const way = row.payFrom ?? 'deposit';
            if (pay && pay !== way) {
              say(`this agent's sandbox is paid from the ${way === '0g-account' ? '0G account' : 'sandbox deposit'}; only \`reset ${row.agentId} pay=…\` moves it\n`);
              continue;
            }
            if (row.phase !== 'stopped') { say(`agent ${row.agentId} is ${row.phase} — a plain start cannot revive it; run: reset ${row.agentId}\n`); continue; }
            if (way === '0g-account' && !(await accountSteps(ag, ask, ctx, irq))) { say(`start cancelled — ${AS_IT_IS}\n`); continue; }
            const baseline = await baselineWhile(() => ensureOwnerReady(ag, ask, way, 'start', 'start', ctx), attestorUrl, row.sealId, asked);
            if (!baseline) { if (way !== '0g-account') say('start cancelled\n'); continue; }
            say(`starting agent ${row.agentId}…\n`);
            await ag.agent.start(row.sealId, row.sandboxId);
            const r = await waitRunningInterruptible(irq, attestorUrl, row.sealId, row.agentId, baseline, 'start');
            if (r) runs(row.agentId);
            continue;
          }
          const way = await resetPayFrom({ ag, ask, given: pay, row: { sandboxId: undefined, payFrom: row.payFrom ?? null } });
          if (way === '0g-account' && !(await accountSteps(ag, ask, ctx, irq))) { say(`start cancelled — ${AS_IT_IS}\n`); continue; }
          const baseline = await baselineWhile(() => ensureOwnerReady(ag, ask, way, undefined, 'start', ctx), attestorUrl, row.sealId, asked);
          if (!baseline) { if (way !== '0g-account') say('start cancelled\n'); continue; }
          let startMax: { limit: number; image: string } | 'none' | undefined;
          if (way === '0g-account') {
            startMax = await sayAccountPrice(ag, say, row.placement?.hourlyMicros ?? null);
            if (startMax === 'none') { say('start cancelled — nothing was signed\n'); continue; }
          }
          say(`starting agent ${row.agentId}…\n`);
          await ag.agent.start(row.sealId, { payFrom: way, ...(typeof startMax === 'object' ? { maxHourlyMicros: startMax.limit, sealedImage: startMax.image } : {}) });
          const r = await waitRunningInterruptible(irq, attestorUrl, row.sealId, row.agentId, baseline, 'start');
          if (r) runs(row.agentId);
          continue;
        }
        // reset — every agent runs on 0g-harness; one on a retired framework
        // is converted at the boot this reset starts.
        // LEGACY(framework-migration): the retired-framework note.
        say(await retiredNote(row.framework, attestorUrl));
        const way = await resetPayFrom({ ag, ask, given: parsePayArg(args[1]), row });
        const plan = await resetInferencePlan(ag, row.sealId, factsAsked(asked, attestorUrl, row.sealId));
        const provider = plan.provider;
        await ag.agent.assertProviderSupported(provider, { sealId: row.sealId, maxAgeMs: PROVIDERS_STAND_MS });
        const key = await resetModelKey(ag.credentials, row.sealId, provider, keyPrompt(ask), await imagesReadTheSet(ag));
        if (way === '0g-account' && !(await accountSteps(ag, ask, ctx, irq))) { say(`reset cancelled — ${AS_IT_IS}\n`); continue; }
        const baseline = await baselineWhile(() => ensureOwnerReady(ag, ask, way, undefined, 'reset', ctx), attestorUrl, row.sealId, asked);
        if (!baseline) { if (way !== '0g-account') say('reset cancelled\n'); continue; }
        let resetMax: { limit: number; image: string } | 'none' | undefined;
        if (way === '0g-account') {
          resetMax = await sayAccountPrice(ag, say, row.placement?.hourlyMicros ?? null);
          if (resetMax === 'none') { say('reset cancelled — nothing was signed\n'); continue; }
        }
        await applyResetInference(ag, row.sealId, plan, out);
        say(`resetting agent ${row.agentId}…\n`);
        forgetAgentConversations(String(row.agentId));
        await ag.agent.reset(row.sealId, { provider, ...key, payFrom: way, ...(typeof resetMax === 'object' ? { maxHourlyMicros: resetMax.limit, sealedImage: resetMax.image } : {}), onWarn: (w) => say(`⚠ ${w}\n`) });
        const r = await waitRunningInterruptible(irq, attestorUrl, row.sealId, row.agentId, baseline, 'reset');
        if (r) {
          void ag.credentials.resyncModelKey(row.sealId, { agentUrl: r.url }).catch(() => undefined);
          runs(row.agentId);
        }
        continue;
      }

      if (cmd === 'retry') {
        // Resume a FAILED deploy/clone under the SAME identity (sealId) —
        // the attestor re-runs the failed idempotent stages (storage, mint,
        // setAgentURI). Never redeploy a failed row: that would orphan the
        // identity. Container work isn't retried here — once minted, use
        // `reset <id>` to bring the agent up.
        if (!args[0]) { say('usage: retry <agentId|sealId> [pay=0g-account|deposit]\n'); continue; }
        const ag = await withWallet(ctx);
        let row: Awaited<ReturnType<typeof findAgentRow>>;
        try {
          row = await findAgentRow(ag, args[0]);
        } catch (e) {
          throw new CliError('UNKNOWN', 'your agent rows could not be read — cannot tell how its sandbox is paid for; try again', {
            details: { cause: e instanceof Error ? e.message : String(e) },
          });
        }
        if (!row) throw agentNotFound(args[0]);
        const label = row.agentId != null ? String(row.agentId) : sealPrefixOf(row.sealId);
        if (row.phase !== 'failed') {
          const next = row.agentId == null ? '' : row.phase === 'offline' ? `; it is minted, bring it up with: reset ${label}` : row.phase === 'stopped' ? `; bring it up with: start ${label}` : '';
          say(`agent ${label} is ${row.phase} — retry only applies to a deploy that failed${next}\n`);
          continue;
        }
        const way = await resetPayFrom({ ag, ask, given: parsePayArg(args[1]), row: { sandboxId: row.sandboxId ?? undefined, payFrom: row.payFrom } });
        if (way === '0g-account' && !(await ensureAccountPermission({ ag, ask, say }))) { say('retry cancelled — nothing was signed\n'); continue; }
        let retryMax: { limit: number; image: string } | 'none' | undefined;
        if (way === '0g-account') {
          retryMax = await sayAccountPrice(ag, say, row.placement?.hourlyMicros ?? null);
          if (retryMax === 'none') { say('retry cancelled — nothing was signed\n'); continue; }
        }
        say(`retrying agent ${label}: running its failed steps again (Esc does not stop this; it can take a minute)…\n`);
        try {
          const agentId = await retryMintRecovery(ag.agent, row.sealId, { payFrom: way, ...(typeof retryMax === 'object' ? { maxHourlyMicros: retryMax.limit, sealedImage: retryMax.image } : {}) });
          say(`recovered: agent ${agentId} minted under the same identity\n`);
          say(`it lands offline — bring it up with: reset ${agentId}\n`);
        } catch (e) {
          if ((e as { code?: string }).code === 'stages_unreadable') {
            say(`${(e as Error).message}\n`);
            continue;
          }
          const p = explainError(e);
          say(`error: still failing — ${p.message.replace(/^the deploy stopped before the mint: /, '')}\n`);
          say(`  → once the cause is fixed, \`retry ${label}\` again; \`status ${label}\` shows it in full\n`);
        }
        continue;
      }

      if (cmd === 'settings') {
        // The document is the owner's in both directions — reading it is
        // owner-signed too — so the wallet is needed even for a bare show.
        if (!args[0]) { out('usage: settings <agentId|sealId> [model=… thinking=low|high|max provider=… others=<json> | versions]\n'); continue; }
        const ag = await withWallet(ctx);
        const row = await findAgentRow(ag, args[0]);
        if (!row) throw agentNotFound(args[0]);
        await settingsOp(ag, row.sealId, args.slice(1), row.phase === 'running' && row.url ? row.url : undefined, row.framework, ask, `settings ${args[0]} versions`);
        continue;
      }

      if (cmd === 'cred') {
        // The owner's credentials for an agent (cli/credentials.ts); every
        // subcommand is owner-signed.
        if (!args[0]) { say('usage: cred <agentId|sealId> [ls|set|rm|connect|disconnect|reveal|pending|approve|deny|log] · cred pending · cred notify [email|off] · cred presets — `help` has the keys\n'); continue; }
        const ag = await withWallet(ctx);
        if (await credOwnerOp(ag, args, credIO(ask))) continue;
        const row = await findAgentRow(ag, args[0]);
        if (!row) throw agentNotFound(args[0]);
        await credInShell(irq, args.slice(1), (io) => credOp(ag, row.sealId, args.slice(1), { ...credIO(ask), ...io }, row.phase === 'running' && row.url ? row.url : undefined));
        continue;
      }

      if (cmd === 'authorizer') {
        // Extra args are ambiguous (`authorizer <id> <addr> off` — set or
        // clear?) — refuse rather than silently act on a guess.
        if (!args[0] || args.length > 2) { say('usage: authorizer <agentId|sealId> [address|off]\n'); continue; }
        if (!args[1]) {
          // Read-only: anyone can inspect any agent's fork policy.
          const ag = await clientFor(ctx, false);
          const id = await mintedTokenId(ag, args[0]);
          const a = await ag.agent.cloneAuthorizerOf(id);
          out(a === ZERO_ADDR
            ? `agent ${id}: fork sales closed (no effective policy)\n`
            : `agent ${id}: fork policy ${a}\n`);
          continue;
        }
        const ag = await withWallet(ctx);
        const id = await mintedTokenId(ag, args[0]);
        let target = args[1].toLowerCase() === 'off' ? ZERO_ADDR : args[1];
        if (target.toLowerCase() === 'standard') {
          // Resolve the OFFICIAL stock policy from the attestor /config so
          // publishers don't hand-copy addresses out of DEPLOYMENT.md.
          const cfg = await (await fetch(`${requireAttestorUrl(ctx.env)}/config`)).json() as { standard_clone_authorizer_addr?: string };
          if (!cfg.standard_clone_authorizer_addr) {
            say('this attestor does not advertise a standard clone policy (standard_clone_authorizer_addr missing from /config) — pass the policy address explicitly\n');
            continue;
          }
          target = cfg.standard_clone_authorizer_addr;
          say(`standard policy: ${target}\n`);
        }
        if (target !== ZERO_ADDR && !isAddress(target)) { say(`${addressProblem(target, 'the policy')} — or \`standard\`, or \`off\`\n`); continue; }
        const tx = await ag.agent.setCloneAuthorizer(id, target as Address);
        await ag.agent.waitForTransaction(tx);
        out(target === ZERO_ADDR
          ? `agent ${id}: fork sales closed\n`
          : `agent ${id}: fork policy set to ${target}\n    allow buyers with: grant ${id} <buyer>\n`);
        continue;
      }

      if (cmd === 'grant' || cmd === 'revoke') {
        if (!args[0] || !args[1]) {
          say(`usage: ${cmd} <agentId|sealId> <buyer>\n`);
          continue;
        }
        if (!isAddress(args[1])) { say(`${addressProblem(args[1], 'the buyer')}\n`); continue; }
        const ag = await withWallet(ctx);
        const id = await mintedTokenId(ag, args[0]);
        const tx = cmd === 'grant'
          ? await ag.agent.grantClone(id, args[1] as Address)
          : await ag.agent.revokeClone(id, args[1] as Address);
        await ag.agent.waitForTransaction(tx);
        out(cmd === 'grant'
          ? `${args[1]} may now fork agent ${id}\n    they clone with: clone ${id}\n`
          : `${args[1]} may no longer fork agent ${id}\n`);
        continue;
      }

      if (cmd === 'transfer') {
        if (!args[0] || !args[1]) { say('usage: transfer <agentId|sealId> <to>\n'); continue; }
        if (!isAddress(args[1])) { say(`${addressProblem(args[1], 'the new owner')}\n`); continue; }
        const ag = await withWallet(ctx);
        const id = await mintedTokenId(ag, args[0]);
        const from = await ag.agent.ownerOf(id);
        // The address on its own line: with it, the question is wider than 80 columns.
        say(`transfer agent ${id} to\n  ${args[1]}\n`);
        const yn = (await ask('IRREVERSIBLE — proceed? [y/N]: ')).trim().toLowerCase();
        if (yn !== 'y' && yn !== 'yes') { say('transfer cancelled\n'); continue; }
        const tx = await ag.agent.transferFrom(from, args[1] as Address, id);
        await ag.agent.waitForTransaction(tx);
        say(`agent ${id} transferred to ${args[1]}\n`);
        say('the new owner acks + resets to take over the runtime; any fork policy you set is now dormant\n');
        continue;
      }

      if (cmd === 'clone') {
        if (!args[0]) { say('usage: clone <agentId|sealId> [to]\n'); continue; }
        const ag = await withWallet(ctx);
        const id = await mintedTokenId(ag, args[0]);
        const key = ctx.env.privateKey ?? loadKey();
        const me = (await addressOf(key as `0x${string}`)) as Address;
        // Route by identity: the source's owner clones directly (owner mode,
        // optional recipient); anyone else can only go through the token's
        // fork policy (the seller must have granted THIS wallet).
        const sourceOwner = await ag.agent.ownerOf(id);
        let params: Parameters<typeof ag.agent.clone>[0];
        if (sourceOwner.toLowerCase() === me.toLowerCase()) {
          const to = args[1] ?? me;
          if (!isAddress(to)) { say(`${addressProblem(to, 'the new owner')}\n`); continue; }
          params = { sourceAgentId: id, targetOwner: to as Address };
        } else {
          if (args[1]) { say('policy clones always mint to YOUR wallet — drop the <to> argument\n'); continue; }
          params = { sourceAgentId: id, targetOwner: me, authorization: { authData: '0x' } };
        }
        if (!(await ensureCloneReady(ag, ask))) { say('clone cancelled — prepaid balance too low\n'); continue; }
        say(`cloning agent ${id}… (TEE re-seal + on-chain mint, may take a minute)\n`);
        const r = await ag.agent.clone(params, { wait: 'minted' });
        say(`cloned: new agent ${r.agentId} → ${params.targetOwner}\n`);
        say(`it lands offline — its owner brings it up with: reset ${r.agentId}\n`);
        continue;
      }

      if (cmd === 'hello') {
        // Public inspection of ANY agent (yours or not) — no wallet needed.
        if (!args[0] || args.length > 2 || (args[1] !== undefined && args[1] !== 'full')) { out('usage: hello <agentId|sealId> [full]\n'); continue; }
        const ag = await clientFor(ctx, false);
        const ref = parseAgentRef(args[0]);
        const rows = await ag.agent.listDeployments();
        rememberAgentIds(rows);
        const row = pickRow(ref, args[0], rows);
        if (!row) throw agentNotFound(args[0]);
        if (row.phase !== 'running' || !row.url) { say(`agent ${args[0]} is ${row.phase ?? 'unknown'} — not reachable\n`); continue; }
        // With a wallet configured, declare it as the proof's redeemer so this
        // visit banks a rating ticket (see `rate`). Still no signing involved.
        const helloKey = ctx.env.privateKey ?? loadKey() ?? undefined;
        const helloAddr = helloKey ? ((await addressOf(helloKey)) as `0x${string}`) : undefined;
        await showHello(ag, row.url, { full: args[1] === 'full', more: `hello ${args[0]} full` }, helloAddr);
        continue;
      }

      if (cmd === 'call') {
        // Use an agent's public service as a client — the experience that
        // earns the right to rate. The response banks a rating ticket bound
        // to your wallet; `call <id>` alone lists the services.
        if (!args[0]) { say('usage: call <agentId|sealId> [</path> [json-body]]\n'); continue; }
        const ag = await withWallet(ctx);
        const my = (await addressOf(ctx.env.privateKey!)) as `0x${string}`;
        const row = await findAgentRow(ag, args[0]);
        if (!row) throw agentNotFound(args[0]);
        if (row.phase !== 'running' || !row.url) { say(`agent ${args[0]} is ${row.phase ?? 'unknown'} — not reachable\n`); continue; }
        // Service table for method resolution (no client address — this lookup
        // is not the interaction being rated, so it must not bank a ticket).
        const services = await servicesOf(row.url);
        if (!args[1]) {
          if (!services.length) { say('this agent registers no public services (only /hello)\n'); continue; }
          say('services:\n');
          for (const sv of services) say(`  ${sv.method.padEnd(4)} ${sv.path.padEnd(24)} ${sv.transport === 'mcp' ? '[mcp] ' : ''}${sv.description ?? ''}${sv.skill ? `  [skill: ${sv.skill}]` : ''}\n`);
          say(`call one with: call ${args[0]} <path> [json-body]${services.some((sv) => sv.transport === 'mcp') ? '\n[mcp] entries speak MCP (JSON-RPC over POST) — mount the path in an MCP client; a plain call posts raw JSON' : ''}\n`);
          continue;
        }
        const path = args[1];
        if (!path.startsWith('/')) { say('path must start with /\n'); continue; }
        // The body is free-form — take it VERBATIM from the line. Running it
        // through the shell-style splitter and re-joining the pieces eats the
        // quote characters a JSON body is made of (`{"a":1}` → `{a:1}`, POSTed
        // as garbage) and rewrites its spacing; the tail after `call <id>
        // <path>` is the body exactly as typed, which is what the agent parses.
        const body = splitHead(line, 3).rest || undefined;
        const registered = services.find((sv) => sv.path === path);
        const method = registered?.method ?? (body ? 'POST' : 'GET');
        if (!registered && path !== '/hello') say(`note: ${path} is not in the agent's service table — calling anyway\n`);

        const started = Date.now();
        const t = await callAgentWithTicket(ag, row.url, path, method, body, my);
        say(`${method} ${path} → ${t.res.status} (${((Date.now() - started) / 1000).toFixed(1)}s)\n`);
        // Display only — hashing above used the full raw bytes.
        let pretty = t.bodyText;
        try { pretty = JSON.stringify(JSON.parse(t.bodyText), null, 2); } catch { /* not JSON */ }
        out(pretty.length > 4096 ? `${pretty.slice(0, 4096)}\n… (${pretty.length} chars total)\n` : `${pretty}\n`);
        if (t.banked) say(`ticket  : banked (${method} ${path}) — spend with \`rate ${row.agentId}\` within ~60 min\n`);
        else if (t.proof) out('ticket  : NOT banked — the signed taskHash does not match the transcript as sent from here ' +
                              '(something between here and the agent re-encoded the request URI or a body)\n');
        else say('ticket  : NOT banked — no serve-proof on the response\n');
        continue;
      }

      if (cmd === 'rate') {
        // Rate an agent you have INTERACTED with: spends a banked serve-proof
        // ticket (from `call`/`hello` within the last hour), then submits
        // canonical 8004 feedback + the TEE verification mark — atomically
        // (EIP-7702) when the environment has a feedbackBatcher. No ticket,
        // no rating: experiencing the agent is what earns the right to rate.
        if (!args[0]) { say('usage: rate <agentId|sealId> [score] [</endpoint>]\n'); continue; }
        const ag = await withWallet(ctx);
        const my = (await addressOf(ctx.env.privateKey!)) as `0x${string}`;
        const row = await findAgentRow(ag, args[0]);
        if (!row) throw agentNotFound(args[0]);
        if (row.agentId == null) { say(`agent ${args[0]} is not minted yet — nothing to rate\n`); continue; }
        const agentId = BigInt(row.agentId);
        // The chain would reject this at the attest step (self-feedback); say it upfront.
        const agentOwner = await ag.agent.ownerOf(agentId);
        if (agentOwner.toLowerCase() === my.toLowerCase()) { say(`agent ${row.agentId} is yours — owners cannot rate their own agent\n`); continue; }

        // `rate <id> [score] [endpoint]` — either trailing arg order works.
        let rawScore = '';
        let endpointFilter = '';
        for (const a of args.slice(1)) {
          if (a.startsWith('/')) endpointFilter = a;
          else rawScore = a;
        }

        // Tickets come ONLY from real interactions (call/hello). Newest first.
        let tickets = listProofs(agentId, my);
        if (endpointFilter) tickets = tickets.filter((e) => e.task.uri === endpointFilter);
        if (tickets.length === 0) {
          out(`you hold no unexpired ticket for agent ${row.agentId}${endpointFilter ? ` on ${endpointFilter}` : ''} (tickets live ~1h)\n` +
              `  → experience it first: \`call ${row.agentId}\` lists its services, \`call ${row.agentId} <path>\` uses one, then rate promptly\n`);
          continue;
        }
        let ticket: SavedProof;
        if (tickets.length === 1) {
          ticket = tickets[0];
        } else if (activeInk && !outRedirect) {
          // Under the Ink view: in a drawer.
          const i = await choiceDrawer(activeInk, {
            title: `which interaction are you rating? (${tickets.length} tickets for agent ${row.agentId})`,
            rows: tickets.map((e) => ({
              label: `${cleanCell(e.task.method)} ${cleanCell(e.task.uri)}`,
              detail: `${new Date(e.capturedAt * 1000).toLocaleTimeString()} · expires ${new Date(e.deadline * 1000).toLocaleTimeString()}`,
            })),
          });
          if (i === null) { say('cancelled\n'); continue; }
          ticket = tickets[i];
        } else {
          say(`you hold ${tickets.length} tickets for agent ${row.agentId}:\n`);
          tickets.forEach((e, i) => {
            const at = new Date(e.capturedAt * 1000).toLocaleTimeString();
            const exp = new Date(e.deadline * 1000).toLocaleTimeString();
            say(`  ${i + 1}. ${e.task.method.padEnd(4)} ${e.task.uri.padEnd(24)} ${at}  (expires ${exp})\n`);
          });
          const pick = (await ask('which interaction are you rating? [1]: ')).trim() || '1';
          const n = Number(pick);
          if (!Number.isInteger(n) || n < 1 || n > tickets.length) { say('invalid choice\n'); continue; }
          ticket = tickets[n - 1];
        }
        say(`rating the ${ticket.task.method} ${ticket.task.uri} interaction from ${new Date(ticket.capturedAt * 1000).toLocaleTimeString()}\n`);
        const proof = toServeProof(ticket);

        // Free pre-check before spending gas, on the fields the registry
        // checks (ticketRedeemable) — not on dataOnChain, which it doesn't.
        const v = await ag.reputation.verifyProof(proof);
        if (!ticketRedeemable(v)) {
          // Burn only on a defect of the ticket itself; keep it when the
          // failure is this side's registry configuration (ticketDisposition).
          if (ticketDisposition(v) === 'burn') {
            removeProof(ticket.proof.signature);
            say(`serve-proof failed verification (${v.reasons.join(', ')}) — ticket discarded\n`);
          } else {
            out(`serve-proof not verifiable in this environment (${v.reasons.join(', ')}) — ticket kept\n` +
                `  → check the attestor's verified_feedback_addr / AGENTIC_VERIFIED_FEEDBACK_ADDR\n`);
          }
          continue;
        }
        if (!v.dataOnChain) {
          out(`note: the agent has committed new state since this interaction (a dataHash in the ticket is no longer current) — ` +
              `the ticket still redeems, and the rating records the version that served you\n`);
        }
        if (v.layersListed === false) {
          // The registry records a v2 proof's layers without checking the
          // trust lists, so this is information, not a refusal.
          out(`note: a version this interaction ran on is not on the trust registry's lists now — ` +
              `the ticket still redeems, and the rating records the versions that served you\n`);
        }

        if (!rawScore) rawScore = (await ask('score [1-5]: ')).trim();
        if (!/^-?\d+$/.test(rawScore)) { say('score must be an integer\n'); continue; }
        say('submitting: canonical 8004 feedback + TEE attestation…\n');
        const fb = await ag.reputation.giveFeedback({
          agentId, value: BigInt(rawScore), serveProof: proof, endpoint: ticket.endpoint, task: ticket.task,
        });
        await ag.reputation.waitForTransaction(fb.attestTx);
        removeProof(ticket.proof.signature);
        const atomic = fb.feedbackTx === fb.attestTx;
        say(`rated agent ${row.agentId}: ${rawScore} — canonical index ${fb.feedbackIndex}, TEE-verified (endpoint ${ticket.task.uri})${atomic ? ', atomic' : ''} (tx ${fb.attestTx})\n`);
        continue;
      }

      if (cmd === 'doctor' || cmd === 'status' || cmd === 'providers' || cmd === 'releases') {
        // The one-shot commands, run here as from the OS shell. doctor ends
        // with its own summary line, so its closing error is not repeated.
        const runCommand = { doctor: doctorCommand, status: statusCommand, providers: providersCommand, releases: releasesCommand }[cmd];
        try {
          await runCommand({ env: ctx.env, json: false, positionals: args, flags: { mine: false } });
        } catch (e) {
          if (cmd === 'doctor' && e instanceof CliError && e.details) continue;
          throw e;
        }
        continue;
      }

      if (cmd === 'use' || cmd === 'link') {
        let ref = args[0];
        if (!ref) {
          // Bare: pick one of your agents (the framed view's drawer); at
          // readline's prompt, your agents and the usage.
          if (!managerInk) {
            await readMine();
            for (const r of homeRows(mine.rows, { ...plainPaint(), max: HOME_AGENTS })) term(`${r}\n`);
            say('usage: use <agentId|sealId>\n');
            continue;
          }
          ref = (await pickAgent()) ?? '';
          if (!ref) continue;
        }
        const ag = await withWallet(ctx);
        const s = await attach(ag, requireAttestorUrl(ctx.env), ref, ask);
        await keysBack(() => enterSession(s, ask, irq, ctx)); // the session's keys are its own
        continue;
      }

      if (cmd === 'deploy') {
        const ag = await withWallet(ctx);
        const s = await deployWizard(ag, requireAttestorUrl(ctx.env), ask, ctx, irq);
        if (!s) continue; // mint only, or the wait was stopped: the wizard said which
        await keysBack(() => enterSession(s, ask, irq, ctx));
        continue;
      }

      // One line: the nearest command, and where the rest are.
      const near = didYouMean(cmd, L1_WORDS.map((w) => w.trim()));
      say(`unknown command: ${cleanCell(cmd)}${near ? ` — did you mean \`${near}\`?` : ''} · \`help\` lists the commands\n`);
    } catch (e) {
      // Keep the REPL alive on operational errors: one or two plain lines
      // and the remedy, never a raw HTTP body or a viem dump (plain.ts).
      // stdin closed (Ctrl-D, the end of piped input) ends the shell.
      if ((e as { code?: string }).code === 'ERR_USE_AFTER_CLOSE') throw e;
      if (isCancelled(e)) say('cancelled\n');
      else {
        const p = explainError(e);
        say(`error: ${p.message}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`);
      }
    }
  }
}

/** One client per (attestor,key) pair, cached across REPL commands —
 *  rebuilding the SDK (a /config fetch + viem clients) on EVERY command is
 *  what made the REPL feel slow. login/env changes invalidate naturally
 *  because the cache key changes. */
let cachedClient: { key: string; ag: Promise<AgenticID> } | null = null;
/**
 * Show, or merge-and-write, an agent's settings document — the owner's
 * configuration (which model it thinks with, and how hard). Shared by L1
 * `settings <id>`, L2 `/settings` and L2 `/think`, so the grammar, the
 * refusals and the conflict handling are the same in all three.
 *
 * A bare call shows; `key=value` args merge onto the stored document and
 * write it back, owner-signed — reading is owner-signed too, so `ag` must
 * carry a wallet either way. The catalog check inside setSettings warns
 * before signing and never blocks — the container is the gate.
 *
 * Returns the document now in force (unchanged on a bare show), so a caller
 * like /think can report the level that actually landed.
 */
/**
 * A spinner line while something slow runs, on a terminal: `⠹ applying the
 * settings… (6s)`, from 0.4 s on. The returned function clears it; `clear`
 * on it takes it off for a line printed meanwhile (the next tick draws it
 * again under that line).
 */
function progressLine(label: string): { stop(): void; clear(): void } {
  if (!process.stdout.isTTY) return { stop() {}, clear() {} };
  const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
  const t0 = Date.now();
  let spin = 0;
  let shown = false;
  let timer: NodeJS.Timeout | null = null;
  // Under the Ink view: its status row.
  const clear = (): void => {
    if (!shown) return;
    if (activeInk) activeInk.status(null);
    else term('\r\x1b[2K');
    shown = false;
  };
  const paint = (): void => {
    spin = (spin + 1) % SPIN.length;
    const line = cleanCell(`${SPIN[spin]} ${label}… (${Math.floor((Date.now() - t0) / 1000)}s)`);
    if (activeInk) activeInk.status(line);
    else term(`\r\x1b[2K  ${line}`);
    shown = true;
  };
  const first = setTimeout(() => { paint(); timer = setInterval(paint, 1000); }, 400);
  return {
    stop() { clearTimeout(first); if (timer) clearInterval(timer); clear(); },
    clear,
  };
}

// LEGACY(framework-migration): `framework` serves only the retired-framework checks.
async function settingsOp(
  ag: AgenticID, sealId: `0x${string}`, args: string[], serveBase?: string, framework?: string | null, ask?: (q: string) => Promise<string>,
  versionsCmd = '/settings versions',
  expectVersion?: number,
): Promise<SettingsDoc | null> {
  // `versions` alone lists the versions to pick from; anything else is
  // assignments (throws CliError on a bad key/level).
  const { versions: versionsView, assignments } = settingsArgs(args);
  // LEGACY(framework-migration): refusals for an agent on a retired framework.
  assertOthersFitFramework(assignments, framework);
  assertVersionsFitFramework(assignments, framework);
  const { settings: current, version } = await ag.agent.getSettings(sealId);
  if (expectVersion !== undefined && version !== expectVersion) {
    say(`⚠ the settings changed since they were read (version ${expectVersion} → ${version}); nothing was written — repeat your command to apply it on top of them\n`);
    return current;
  }
  if (!assignments.length) {
    // The versions a 0g-harness agent can be pinned to: which it runs on one
    // line, all of them with `versions`. Advisory: a chain without a trust
    // registry, or an unreadable one, just shows nothing.
    // LEGACY(framework-migration): the framework test; a retired framework has no versions.
    const harness = isHarnessFramework(framework);
    const listed = harness ? await ag.agent.listedVersions().catch(() => null) : null;
    if (versionsView) {
      // LEGACY(framework-migration): an agent on a retired framework.
      if (!harness) out(`this agent runs ${framework ?? 'another framework'} — only a 0g-harness agent has versions to pick\n`);
      else if (!listed) out('the trust registry could not be read — no versions to show\n');
      else for (const l of renderListedVersions(listed, current?.versions)) out(`  ${l}\n`);
      return current;
    }
    for (const l of renderSettings(current)) out(`  ${l}\n`);
    if (listed) out(`  ${renderVersionsLine(listed, current?.versions)}\n`);
    const items = ['model=<id>', 'thinking=low|high|max', 'provider=<name>', "others='<json>' (quote it)", ...(listed ? [`pin a version: ${versionsCmd}`] : [])];
    for (const l of changeWith(items, wrapWidth())) out(`${l}\n`);
    return current;
  }
  const next = applyAssignments(current, assignments);
  // A document with no model is the one the container hard-fails on and
  // last-known-good cannot cover — refuse before signing, and say so.
  assertModelPresent(next, current !== null);
  // Subagents turned on with no models named: the owner picks them (the Ink
  // view), else the main model's fast sibling; the agent picks among them
  // and its own model per helper.
  const nextOthers = next.others && typeof next.others === 'object' && !Array.isArray(next.others) ? next.others as Record<string, unknown> : null;
  const wasOn = (current?.others as Record<string, unknown> | undefined)?.subagents === true;
  if (ask && nextOthers?.subagents === true && !wasOn && !('subagentModels' in nextOthers)) {
    const picked = await chooseSubagentModels(ag, sealId, next, ask, serveBase);
    if (picked === null) { out('cancelled — nothing written\n'); return current; }
    if (picked) next.others = { ...nextOthers, subagentModels: picked };
  }
  const filled = await fillSubagentModels(current, next, (provider) => ag.agent.listModelCaps({ provider }));
  if (filled) out(`${filled}\n`);
  assertSubagentDefaultOffered(next);
  // LEGACY(framework-migration): the framework argument (hermes needs no tool model).
  await assertModelFitsFramework(assignments, next, framework, (provider) => ag.agent.listModelCaps({ provider }));
  const providerChanged = changesProvider(current, next);
  // The agent takes the switch only with a key for the new provider in its
  // credential set; an image from before model keys in the set takes it at
  // a reset with the key.
  let pendingReset = false;
  if (providerChanged) {
    const provider = next.provider ?? '0g-compute';
    const keyIO = ask ? credIO(ask) : { json: false, out: (l: string) => say(`${l}\n`), secret: async () => '' };
    if (await ensureModelKey(ag, sealId, provider, keyIO, serveBase ? { agentUrl: serveBase } : undefined) === 'unsupported') {
      requireConfiguredInferenceKey(provider);
      pendingReset = true;
    }
  }
  // Writing and pushing take a while (a signature, the attestor, the
  // container applying it): a spinner says it is under way.
  let busy = progressLine('writing the settings');
  try {
    // The catalog advisory speaks when this write sets the model or the
    // provider, not again on every later write that leaves them alone.
    await ag.agent.setSettings(sealId, next, {
      baseVersion: version,
      ...(touchesModel(assignments) ? { onWarn: (w: string) => { busy.clear(); out(`⚠ ${w}\n`); } } : {}),
    }).finally(() => busy.stop());
    for (const l of renderSettings(next)) out(`  ${l}\n`);
    const subNote = subagentModelsNote(current, next);
    if (subNote) out(`${subNote}\n`);
    if (providerChanged) {
      completionProvider = next.provider ?? '0g-compute';
      chatModelIds = providerModelIds[completionProvider] ?? [];
    }
    if (pendingReset) {
      say(`saved; provider change pending — run reset with the ${next.provider} key\n`);
      return next;
    }
    // Push to the running container so a change made mid-conversation takes
    // effect NOW, not at the next boot. Best-effort: the write above is
    // durable, so a push failure is a note, never an error. The command-line
    // `settings` already did this; the in-session /settings and /think — the
    // likeliest place to retune an agent you are talking to — used to defer to
    // a reset (found live: /settings thinking=high said "next boot" while the
    // agent was running).
    if (serveBase) {
      try {
        busy = progressLine('applying them to the running agent');
        const r = await ag.agent.getAgentIdBySealId(sealId)
          .then((agentId) => ag.agent.pushSettingsToContainer(serveBase, agentId, next))
          .finally(() => busy.stop());
        out(`saved; ${r.note ?? 'applied to the running container'}\n`);
      } catch (e2) {
        // One line (a chain read's error is many).
        const msg = explainError(e2).message;
        if (requiresProviderReset(e2)) {
          say(`saved; provider change pending — run reset with the ${next.provider} key\n`);
          return next;
        }
        // A container that ANSWERED and refused (HTTP status) will refuse the
        // same document on the next boot too and fall back to last-known-good;
        // only an UNREACHABLE container (no HTTP status) applies it next boot.
        if (/HTTP \d/.test((e2 as Error).message)) {
          say(`saved, but the running container REFUSED it (${msg}) — a refused document does not boot, so the agent keeps its current configuration until you store one it accepts\n`);
        } else {
          say(`saved, but the running container was unreachable (${msg}) — it applies on the next boot\n`);
        }
      }
    } else {
      say(`saved; the container applies it at its next boot (reset applies it now)\n`);
    }
    return next;
  } catch (e) {
    if (!(e instanceof SettingsConflictError)) throw e;
    // Someone else edited this agent between the read and the write. Show
    // what is there now and let the owner decide — a quiet retry here would
    // be this REPL choosing to discard the other change.
    say(`⚠ ${e.message}\n  the document now stored (version ${e.currentVersion}):\n`);
    for (const l of renderSettings(e.current)) say(`    ${l}\n`);
    say('  nothing was written — repeat your command to apply it on top of that\n');
    return e.current;
  }
}

async function clientFor(ctx: CommandContext, withWalletOpt: boolean): Promise<AgenticID> {
  const cacheKey = `${ctx.env.attestorUrl}|${withWalletOpt ? ctx.env.privateKey ?? '' : ''}`;
  if (cachedClient?.key === cacheKey) return cachedClient.ag;
  const made = { key: cacheKey, ag: buildClient(ctx.env, withWalletOpt ? { withWallet: true } : {}) };
  cachedClient = made;
  made.ag.catch(() => { if (cachedClient === made) cachedClient = null; });
  return made.ag;
}

/** The agent's avatar as terminal art. Source of truth is the CARD's stored
 *  image (agent_card.image, frozen at mint — the exact image the dashboard
 *  shows), so the CLI can never drift from other surfaces; the attestor's
 *  live /avatar/:sealId derivation is only the fallback for cards without
 *  one. */
async function fetchAvatarLines(attestorUrl: string, sealId: string): Promise<string[] | null> {
  const B64 = 'data:image/svg+xml;base64,';
  try {
    const d = (await (await fetch(`${attestorUrl}/deployment/${sealId}`, { signal: AbortSignal.timeout(3000) })).json()) as { agent_card?: { image?: string } };
    const img = d.agent_card?.image;
    if (img?.startsWith(B64)) {
      const lines = svgPixelLines(Buffer.from(img.slice(B64.length), 'base64').toString('utf8'));
      if (lines) return lines;
    }
  } catch { /* fall through to the live derivation */ }
  try {
    const r = await fetch(`${attestorUrl}/avatar/${sealId}.svg`, { signal: AbortSignal.timeout(3000) });
    return r.ok ? svgPixelLines(await r.text()) : null;
  } catch {
    return null;
  }
}

/** Call one of an agent's endpoints, capturing the serve-proof AND its
 *  task-receipt materials. With `clientAddr` the request declares
 *  X-Client-Address, so the proof is redeemable by that wallet — and gets
 *  banked in the proof jar as a rating ticket (only when the locally
 *  recomputed taskHash matches the signed one, so a mangled transcript never
 *  banks an unusable reveal). Non-2xx responses bank too: a failed
 *  interaction is still an interaction — arguably the one you most want to
 *  rate. */
async function callAgentWithTicket(
  ag: AgenticID,
  url: string,
  path: string,
  method: string,
  body: string | undefined,
  clientAddr?: `0x${string}`,
): Promise<{ res: Response; bodyText: string; proof: ServeProof | null; task: TaskReveal | null; banked: boolean }> {
  const target = `${url}${path}`;
  const bodyBytes = body ? new TextEncoder().encode(body) : new Uint8Array(0);
  const res = await fetch(target, {
    method,
    headers: {
      ...(clientAddr ? { 'X-Client-Address': clientAddr } : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    ...(body ? { body } : {}),
  });
  const raw = new Uint8Array(await res.arrayBuffer());
  const bodyText = new TextDecoder().decode(raw);
  const proof = ag.reputation.proofFromResponse(res);
  let task: TaskReveal | null = null;
  let banked = false;
  if (proof) {
    // The uri is Go's r.URL.RequestURI() of what was sent (requestUriCandidates
    // covers the forms a client may put on the wire).
    for (const uri of requestUriCandidates(target)) {
      const candidate: TaskReveal = {
        method,
        uri,
        reqBodyHash: keccak256(bodyBytes),
        respBodyHash: keccak256(raw),
        statusCode: res.status,
      };
      if (taskHashOf(candidate) === proof.taskHash) { task = candidate; break; }
    }
    if (clientAddr && proof.submitter.toLowerCase() === clientAddr.toLowerCase() && task) {
      saveProof(proof, task, target);
      banked = true;
    }
  }
  return { res, bodyText, proof, task, banked };
}

async function helloWithTicket(
  ag: AgenticID,
  url: string,
  clientAddr?: `0x${string}`,
): Promise<{ res: Response; bodyText: string; proof: ServeProof | null; task: TaskReveal | null; banked: boolean }> {
  return callAgentWithTicket(ag, url, '/hello', 'GET', undefined, clientAddr);
}

/** The one way the shell says an agent reference names no agent. */
function agentNotFound(refInput: string): CliError {
  return new CliError('AGENT_NOT_FOUND', `agent ${cleanCell(refInput)} does not exist on this attestor`, {
    remedy: listRemedy(),
  });
}

/** Where to look up the agents: the shell's `list` marks yours with `*`;
 *  the one-shot `list` has no marks. */
function listRemedy(): string {
  return currentSurface() === 'shell' ? '`list` shows the agents here (* marks yours)' : '`0g-agentdna list` shows the agents here';
}

/**
 * Ask for an amount of OG until the answer is one (parseOgAmount says what
 * is wrong with any other); Enter cancels (null) — a money question has no
 * default.
 */
async function askAmount(ask: (q: string) => Promise<string>, q: string): Promise<bigint | null> {
  for (;;) {
    const a = (await ask(q)).trim();
    if (!a) return null;
    try {
      return parseOgAmount(a);
    } catch (e) {
      say(`  ${(e as Error).message}\n`);
    }
  }
}

/** Public-listing row for an agentId/sealId(/unique-prefix) reference, or undefined. */
async function findAgentRow(ag: AgenticID, refInput: string): Promise<Awaited<ReturnType<AgenticID['agent']['listDeployments']>>[number] | undefined> {
  const ref = parseAgentRef(refInput);
  const rows = await ag.agent.listDeployments();
  return pickRow(ref, refInput, rows);
}

/** Match rows against a ref; a sealId PREFIX must be unique (ambiguity throws). */
function pickRow<T extends { agentId?: unknown; sealId?: string }>(
  ref: AgentRef,
  refInput: string,
  rows: T[],
): T | undefined {
  const hits = rows.filter((r) =>
    ref.kind === 'agentId'
      ? String(r.agentId ?? '') === String(ref.agentId)
      : !!r.sealId && refMatchesSeal(ref, r.sealId));
  if (ref.kind === 'sealPrefix' && hits.length > 1) {
    throw new CliError('BAD_AGENT_REF', `"${refInput}" matches ${hits.length} agents — add more hex chars`, {
      remedy: 'use `list` and copy a longer prefix (or the full sealId)',
    });
  }
  return hits[0];
}

/** The agent's registered service table (from its /hello; empty on failure). */
async function servicesOf(url: string): Promise<Array<{ path: string; method: string; description?: string; skill?: string; transport?: string; state?: string }>> {
  try {
    const b = (await (await fetch(`${url}/hello`)).json()) as {
      services?: Array<{ path: string; method: string; description?: string; skill?: string; transport?: string; state?: string }>;
    };
    // entry #0 is /hello itself — callable but not a business service; keep it out of the picker
    return (b.services ?? []).filter((sv) => sv.path !== '/hello' && (!sv.state || sv.state === 'running'));
  } catch {
    return [];
  }
}

/** The two capability lists of a /hello body: services (agent-registered
 *  endpoints, entry #0 is /hello itself) and routes (framework-declared
 *  prefixes, the owner's API). */
export interface HelloSurface {
  services?: { path: string; method: string; description?: string; skill?: string; transport?: string; state?: string }[];
  routes?: { prefix: string; kind?: string; auth?: string; signed: boolean; description?: string }[];
}

/** `s` cut to `width` code points, ending in … when cut. */
function fitLine(s: string, width: number): string {
  const cps = [...s];
  return cps.length <= width ? s : `${cps.slice(0, Math.max(0, width - 1)).join('')}…`;
}

/** `head` and as many of `names` as fit in `width`, comma-separated, ending
 *  in `, …` when some are left out. */
function fitNames(head: string, names: string[], width: number): string {
  const all = head + names.join(', ');
  if ([...all].length <= width) return all;
  let line = head;
  for (const [i, name] of names.entries()) {
    const next = line + (i ? ', ' : '') + name;
    if ([...next].length + 3 > width) break;
    line = next;
  }
  return line === head ? `${head}…` : `${line}, …`;
}

/**
 * The services and routes of a /hello as `/hello` and `hello <id>` print
 * them, one string per line, without the line break. Compact (the default): one line per service,
 * cut to `width`, and the routes folded into one line per auth mode, named by
 * their kinds, then a pointer to `more` (the full form of the command). `full`:
 * every field of every entry, as the agent's runtime sent it. Compact cells
 * go through cleanCell, so nothing the agent wrote can add a line.
 */
export function renderHelloSurface(body: HelloSurface, opts: { full: boolean; width: number; more: string }): string[] {
  const services = Array.isArray(body.services) ? body.services : [];
  const routes = Array.isArray(body.routes) ? body.routes : [];
  const lines: string[] = [];
  if (opts.full) {
    if (services.length) {
      lines.push('services:');
      for (const sv of services) {
        lines.push(`  ${sv.method.padEnd(4)} ${sv.path.padEnd(24)} ${sv.state ? `[${sv.state}] ` : ''}${sv.description ?? ''}${sv.skill ? `  [skill: ${sv.skill}]` : ''}`);
      }
    }
    if (routes.length) {
      lines.push('routes:');
      for (const rt of routes) {
        const tags = [rt.kind, rt.auth ? `auth=${rt.auth}` : '', rt.signed ? 'signed' : ''].filter(Boolean).join(' · ');
        lines.push(`  ${rt.prefix.padEnd(29)} ${tags}${rt.description ? `  — ${rt.description}` : ''}`);
      }
    }
    return lines;
  }
  const width = Math.max(40, Math.floor(opts.width) || 80);
  let hidden = routes.length > 0;
  if (services.length) {
    lines.push('services:');
    for (const sv of services) {
      const mcp = sv?.transport === 'mcp' ? '[mcp] ' : '';
      const line = `  ${cleanCell(sv?.method).padEnd(4)} ${cleanCell(sv?.path).padEnd(24)} ${sv?.state ? `[${cleanCell(sv.state)}] ` : ''}${mcp}${cleanCell(sv?.description)}`.trimEnd();
      const shown = fitLine(line, width);
      if (shown !== line || sv?.skill) hidden = true;
      lines.push(shown);
    }
  }
  // One line per auth mode: on every shipped framework that is one line,
  // `owner API (bearer): chat, responses, …`.
  const byAuth = new Map<string, string[]>();
  for (const rt of routes) {
    const auth = cleanCell(rt?.auth) || 'none';
    const name = cleanCell(rt?.kind) || cleanCell(rt?.prefix);
    const names = byAuth.get(auth) ?? [];
    if (name && !names.includes(name)) names.push(name);
    byAuth.set(auth, names);
  }
  for (const [auth, names] of byAuth) {
    lines.push(fitNames(auth === 'none' ? 'routes (no auth): ' : `owner API (${auth}): `, names, width));
  }
  if (hidden) lines.push(fitLine(`(details: ${opts.more})`, width));
  return lines;
}

/** Fetch and print an agent's signed /hello: identity, proof verification,
 *  and its two capability lists (renderHelloSurface: compact unless `full`).
 *  The public way to inspect ANY agent (L1 `hello <id>` and L2 /hello).
 *  `more` is the command that prints the full form. With `clientAddr`, the
 *  serve-proof is banked as a rating ticket. */
async function showHello(
  ag: AgenticID,
  url: string,
  view: { full: boolean; more: string },
  clientAddr?: `0x${string}`,
): Promise<void> {
  const { proof, bodyText, banked } = await helloWithTicket(ag, url, clientAddr);
  let body: { agent?: string; owner?: string; message?: string } & HelloSurface = {};
  try { body = JSON.parse(bodyText); } catch { /* body printed fields stay empty */ }
  const valid = proof ? await ag.reputation.verifyProof(proof) : null;
  const proofLine = valid
    ? `${JSON.stringify(valid.ok)}${valid.ok ? '' : ` (${valid.reasons.join('; ')})`}`
    : '(no proof header)';
  say(`agent   : ${body.agent}\nowner   : ${body.owner}\nproof ok: ${proofLine}\n`);
  // A v2 proof names what each layer ran (sealed/LAYERS.md §7); the header
  // is the agent's, so every field goes through cleanCell. LEGACY(v1): a
  // proof without a version names none.
  if (proof?.version !== undefined) {
    say(`sealed  : ${cleanCell(String(proof.sealedHash ?? '?'))}\nharness : ${cleanCell(String(proof.harnessHash ?? '?'))}\n`);
    if (proof.model || proof.inferenceURL) {
      say(`model   : ${cleanCell(proof.model || '—')}${proof.inferenceURL ? ` via ${cleanCell(proof.inferenceURL)}` : ''}\n`);
    }
  }
  if (banked) out(`ticket  : banked (GET /hello) — spend with \`rate\` within ~60 min\n`);
  for (const line of renderHelloSurface(body, { ...view, width: process.stdout.columns || 80 })) out(`${line}\n`);
}

/** Build a wallet-backed client, turning a missing key into a `login` nudge. */
async function withWallet(ctx: CommandContext): Promise<AgenticID> {
  if (!ctx.env.privateKey) {
    const k = loadKey();
    if (k) ctx.env.privateKey = k;
  }
  if (!ctx.env.privateKey) {
    // With no attestor either (a first run), both are missing: one login sets both.
    const none = !ctx.env.attestorUrl;
    const shell = currentSurface() === 'shell';
    throw new CliError(none ? 'MISSING_ATTESTOR_URL' : 'WALLET_REQUIRED', none
      ? 'nothing is set up yet: no attestor URL and no owner key'
      : 'this needs your owner key, and none is set', {
      remedy: shell
        ? `\`login\` sets ${none ? 'both' : 'it'}`
        : `${shellTo('login', none ? 'set both' : 'save the key')}, or export ${none ? 'AGENTIC_ATTESTOR_URL and ' : ''}AGENTIC_PRIVATE_KEY`,
    });
  }
  return clientFor(ctx, true);
}

/**
 * Where the session sends the agent's owner routes (credentials, settings):
 * the URL the attestor has for the agent now. The agent may be on a new
 * sandbox since this session connected (a reset from elsewhere), and the URL
 * the session holds then reaches nothing. The held one is used when the
 * attestor cannot say; none when the agent is not running here.
 */
export async function ownerRouteUrl(ag: AgenticID, s: Session): Promise<string | undefined> {
  if (!s.client || !s.url) return undefined;
  return ag.credentials.agentUrl(s.sealId).catch(() => s.url);
}

/**
 * Runs a `cred` operation (`sub` is its subcommand and arguments) in the
 * shell. A connect waits for the login to complete and says so, as the
 * one-shot command does, and `set model` for the agent to take the key;
 * Ctrl-C or Esc stops the wait (the login goes on in the browser).
 */
async function credInShell(irq: Interrupt, sub: string[], run: (io: { wait?: boolean; signal?: AbortSignal; quiet?: <T>(f: () => Promise<T>) => Promise<T> }) => Promise<void>): Promise<void> {
  const connect = sub[0] === 'connect';
  const modelSet = sub[0] === 'set' && (sub[1] === 'model' || !!sub[1]?.startsWith('model.'));
  if (!connect && !modelSet) return run({});
  const ac = new AbortController();
  irq.streaming = ac;
  const restore = historyAside(activeRl);
  try {
    await run({ ...(connect ? { wait: true } : {}), signal: ac.signal, quiet: duringWait });
  } finally {
    restore?.(true);
    irq.streaming = null;
  }
}

/** How credOp talks inside the REPL: lines out, values through askSecret. */
function credIO(ask: (q: string) => Promise<string>) {
  return {
    json: false, out: (l: string) => say(`${l}\n`), secret: (p: string) => askSecret(ask, p),
    // The credential prompts' terminal reset: on a terminal only.
    raw: (s: string) => { if (process.stdout.isTTY) term(s); },
    keyPrompt: keyPrompt(ask),
  };
}

/** Prompt for a secret with the typed characters not echoed. readline has no
 *  native masking, so suppress stdout echo for the duration of the question. */
function askSecret(ask: (q: string) => Promise<string>, prompt: string): Promise<string> {
  // The Ink view draws what is typed as `*`, keeps it out of the history and
  // writes the answer to the transcript masked.
  const ink = activeInk;
  if (ink) {
    const afterShown = (ask as Ask).afterShown;
    return ink.secret(() => (afterShown ? afterShown(prompt) : ask(prompt))).then((ans) => {
      const hist = ink.editor.history;
      for (let i = hist.length - 1; i >= 0; i--) if (ans && hist[i] === ans) hist.splice(i, 1);
      return ans;
    });
  }
  // A terminal whose line editing the shell does not do (its output is
  // redirected) shows what is typed as it is typed.
  if (process.stdin.isTTY && activeRl?.terminal === false) {
    return Promise.reject(new CliError('BAD_FLAG', 'a value is typed here only when the session\'s output is a terminal: the terminal would show it as you type', {
      remedy: 'start the session without redirecting its output',
    }));
  }
  return new Promise((res, rej) => {
    const stdout = process.stdout as unknown as { write: (s: string) => boolean };
    const orig = stdout.write.bind(stdout);
    // Echo the typed/pasted characters as `*` so there IS visible feedback
    // (an all-silent prompt reads as a hang). Masking must survive readline's
    // LINE REDRAWS: Backspace/Del/arrows arrive as ONE chunk
    // "ESC[2K ESC[1G <prompt> <typed secret>" — so escape sequences and the
    // prompt are preserved but every other printable character is masked
    // (passing ESC-prefixed or prompt-bearing chunks through raw leaked the
    // full secret on the first edit keystroke).
    stdout.write = (s: string): boolean => {
      if (!s || s === '\r\n' || s === '\n') return orig(s);
      const masked = s
        .split(/(\x1b\[[0-9;?]*[A-Za-z~]|\x1b.)/) // capture ANSI escape sequences
        .map((seg, i) => {
          if (i % 2 === 1 || !seg) return seg; // an escape sequence — keep
          return seg.split(prompt).map((part) => part.replace(/[^\r\n]/g, '*')).join(prompt);
        })
        .join('');
      return orig(masked);
    };
    void ask(prompt).then(
      (ans) => {
        stdout.write = orig;
        // Masking only covers the SCREEN — readline also recorded the line in
        // its history, where ↑ at any later prompt replays the secret in
        // plaintext. Scrub every matching entry.
        const hist = (activeRl as unknown as { history?: string[] } | null)?.history;
        if (hist && ans) {
          for (let i = hist.length - 1; i >= 0; i--) {
            if (hist[i] === ans) hist.splice(i, 1);
          }
        }
        // A terminal's readline already ended the line on Enter; without one
        // nothing did.
        if (!activeRl?.terminal) process.stdout.write('\n');
        res(ans);
      },
      // stdin EOF mid-prompt: restore the write hook BEFORE surfacing, or
      // every later line stays masked.
      (err) => {
        stdout.write = orig;
        rej(err);
      },
    );
  });
}

const ZERO_ADDR = '0x0000000000000000000000000000000000000000';

/** Why `a` is not a usable address, for `what` (the buyer, the new owner…).
 *  A 40-hex address whose mixed case does not match its checksum is a typo
 *  the checksum caught, not a malformed value. Exported for the tests. */
export function addressProblem(a: string, what: string): string {
  return /^0x[0-9a-fA-F]{40}$/.test(a)
    ? `${what} ${cleanCell(a)} fails its checksum (a mistyped character?) — check it, or type it all in lower case`
    : `${what} must be a 0x address (0x and 40 hex digits)`;
}

/** Resolve an agent ref to its minted tokenId (works on ANY agent, not just mine). */
async function mintedTokenId(ag: AgenticID, refInput: string): Promise<bigint> {
  const row = await findAgentRow(ag, refInput);
  if (!row) throw agentNotFound(refInput);
  if (row.agentId == null) throw new CliError('AGENT_NOT_READY', `agent ${cleanCell(refInput)} has no agentId yet — nothing on chain to act on`, { remedy: `${cmdStep('list')} shows its agentId once minted` });
  return BigInt(row.agentId);
}

async function addressOf(key: `0x${string}`): Promise<string> {
  const { privateKeyToAccount } = await import('viem/accounts');
  return privateKeyToAccount(key).address;
}

// ── deploy / attach (from the former chat command) ───────────────────────────

/**
 * Which listed option an answer names: Enter is the default, a number is the
 * option shown with it, and otherwise an option's id or name (any case).
 * null for anything else. Exported for the tests.
 */
export function choiceIndex(answer: string, options: ReadonlyArray<{ id: string; name?: string }>, defaultIndex: number): number | null {
  const a = answer.trim();
  if (!a) return defaultIndex;
  if (/^\d+$/.test(a)) return Number(a) < options.length ? Number(a) : null;
  const l = a.toLowerCase();
  const hit = options.findIndex((o) => o.id.toLowerCase() === l || o.name?.toLowerCase() === l);
  return hit >= 0 ? hit : null;
}

/**
 * Show `options` numbered under `title` and ask for one (choiceIndex). An
 * answer that names none of them is asked again — never replaced with the
 * default. Returns the chosen option's id. Exported for the tests.
 */
export async function askChoice(
  ask: (q: string) => Promise<string>,
  title: string,
  question: string,
  options: ReadonlyArray<{ id: string; name?: string }>,
  defaultIndex: number,
): Promise<string> {
  // Under the Ink view: in a drawer, the default chosen; Esc cancels the
  // command, as at a question. What was chosen stays in the transcript.
  if (activeInk && !outRedirect) {
    const i = await choiceDrawer(activeInk, {
      title: title.trim(),
      hint: '↑↓ · Enter chooses · Esc cancels',
      rows: options.map((o, k) => ({ label: o.id, detail: [o.name && o.name !== o.id ? o.name : '', k === defaultIndex ? 'default' : ''].filter(Boolean).join(' · ') })),
      start: defaultIndex,
    });
    if (i === null) throw cancelled();
    say(`${question}: ${options[i].id}\n`);
    return options[i].id;
  }
  say(`${title}:\n`);
  options.forEach((o, i) => say(`  ${i}. ${o.id}${o.name && o.name !== o.id ? ` (${o.name})` : ''}${i === defaultIndex ? '  (default)' : ''}\n`));
  for (;;) {
    const answer = await ask(`${question} [${defaultIndex}]: `);
    const i = choiceIndex(answer, options, defaultIndex);
    if (i !== null) return options[i].id;
    say(`  "${cleanCell(answer.trim())}" is not in the list — type its number (0–${options.length - 1}) or its name\n`);
  }
}

async function pickInferenceProvider(ask: (q: string) => Promise<string>, preferred: string, among?: string[], title = 'providers'): Promise<string> {
  const providers = among ? knownProviders.filter((provider) => among.includes(provider.id)) : knownProviders;
  const fallback = Math.max(0, providers.findIndex((provider) => provider.id === preferred));
  return askChoice(ask, title, 'provider', providers, fallback);
}

/** The model key prompt of the REPL (cli/modelkey.ts). */
function keyPrompt(ask: (q: string) => Promise<string>) {
  return replKeyPrompt(ask, (p: string) => askSecret(ask, p), (l: string) => say(`${l}\n`));
}

async function sayAccountPrice(ag: AgenticID, sayLine: (t: string) => void, oldHourlyMicros?: number | null): Promise<{ limit: number; image: string } | 'none'> {
  let offer;
  try {
    offer = await ag.sandboxOffer();
  } catch (e) {
    const p = explainError(e);
    sayLine(`error: ${p.message}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`);
    return 'none';
  }
  if (offer.hourlyMicros === null) {
    const p = explainError(new SandboxOfferError());
    sayLine(`error: ${p.message}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`);
    return 'none';
  }
  const limit = defaultMaxHourlyMicros(offer);
  if (oldHourlyMicros != null && offer.hourlyMicros > oldHourlyMicros) sayLine(`now ${usdPerHour(oldHourlyMicros)}\n`);
  sayLine(`${accountPriceLine(offer, limit)}\n`);
  return { limit, image: offer.snapshot };
}

async function ensureOwnerReady(ag: AgenticID, ask: (q: string) => Promise<string>, payFrom?: '0g-account' | 'deposit', action: 'create' | 'start' = 'create', cmd?: 'deploy' | 'start' | 'reset' | 'retry', ctx?: CommandContext): Promise<boolean> {
  if (payFrom === '0g-account') {
    const unknownKey = ctx ? async (): Promise<boolean> =>
      (await accountBehind(await accountIoOf(ag, ctx, ask), { ask: true })).kind === 'account' : undefined;
    if (!(await ensureAccountPermission({ ag, ask, say, ...(unknownKey ? { unknownKey } : {}) }, action))) {
      say(`${cmd ?? 'start'} cancelled — ${cmd === 'deploy' ? 'nothing was created' : 'nothing was signed'}\n`);
      return false;
    }
    const ackTx = await ag.ack({ payFrom: '0g-account' });
    if (ackTx) { say(`acknowledging the trust roots the broker checks (tx ${ackTx}, waiting…)\n`); await ag.agent.waitForTransaction(ackTx); }
    return true;
  }
  // ack (may send a tx) and the effective-balance read are independent —
  // overlap them; the balance gate below still waits for both.
  const effPromise = ag.getEffectiveBalance().catch(() => null);
  const ackTx = await ag.ack();
  if (ackTx) {
    const depositIds = await ag.depositAckAppIds().catch(() => null);
    say(depositIds !== null
      ? `acknowledging the sandbox provider's version (tx ${ackTx}, waiting…)\n`
      : `acknowledging the trust root (tx ${ackTx}, waiting…)\n`);
    await ag.agent.waitForTransaction(ackTx);
  }
  // Gate on the provider's EFFECTIVE balance (on-chain minus outstanding
  // off-chain debt) when reachable — that's what its create gate enforces;
  // the raw chain read is the fallback.
  const eff = await effPromise;
  const bal = eff ? eff.availableWei : await ag.getBalance();
  if (bal < parseEther('0.1')) {
    if (eff && eff.availableWei < eff.balanceWei) {
      const owed = eff.outstandingDebtWei + eff.pendingSettlementWei + eff.reservedWei;
      say(`available balance is ${og(bal)} — on-chain ${og(eff.balanceWei)} minus ${og(owed)} owed/queued off-chain. Deposits settle those first.\n`);
    } else {
      say(`prepaid sandbox balance is ${og(bal)} — deploy/run needs ≥ 0.1 OG.\n`);
    }
    // What the wallet can actually afford: native balance minus a gas
    // reserve. A deposit's principal + fee both come out of native, so
    // suggesting more than this guarantees an "insufficient funds" revert.
    const native = await ag.nativeBalance().catch(() => null);
    const shortfallWei = parseEther('0.1') - (bal < 0n ? 0n : bal);
    const GAS_RESERVE = parseEther('0.05');
    const affordableWei = native != null && native > GAS_RESERVE ? native - GAS_RESERVE : 0n;
    if (native != null && affordableWei < shortfallWei) {
      say(`wallet has only ${og(native)} native gas — not enough to cover a ${og(shortfallWei)} deposit plus fees. Fund the wallet, or use one with more OG.\n`);
      return false;
    }
    // Suggest the shortfall (no arbitrary padding), capped at what's affordable.
    let suggestWei = shortfallWei > 0n ? shortfallWei : parseEther('0.1');
    if (affordableWei > 0n && suggestWei > affordableWei) suggestWei = affordableWei;
    // Enter cancels (a money question has no default). To deposit the
    // suggested amount, the user types it. Typing the amount IS the
    // confirmation; a second [Y/n] was pure friction (review of the topup flows).
    say(`${og(suggestWei)} more brings it to 0.1 OG\n`);
    let amountWei = 0n;
    for (;;) {
      const amt = (await ask('deposit how much OG now? [Enter cancels]: ')).trim();
      if (!amt) { say('cancelled — deposit later with `deposit`.\n'); return false; }
      try {
        amountWei = parseOgAmount(amt);
      } catch (e) {
        say(`  ${(e as Error).message}\n`);
        continue;
      }
      if (native != null && native <= amountWei) {
        say(`  the wallet holds ${og(native)} — not enough for ${ogAmount(amountWei)} OG plus gas\n`);
        continue;
      }
      break;
    }
    const tx = await ag.deposit({ amountWei });
    say(`deposit ${ogAmount(amountWei)} OG (tx ${tx}, waiting…)\n`);
    await ag.waitForTransaction(tx);
  }
  return true;
}

async function ensureCloneReady(ag: AgenticID, ask: (q: string) => Promise<string>): Promise<boolean> {
  if (await brokerOf(ag)) {
    const ackTx = await ag.ack({ payFrom: '0g-account' });
    if (ackTx) { say(`acknowledging the trust roots the broker checks (tx ${ackTx}, waiting…)\n`); await ag.agent.waitForTransaction(ackTx); }
    return true;
  }
  return ensureOwnerReady(ag, ask);
}

/** The CLI's wallet as the 0G account service knows a wallet: it signs in with it. */
async function payingWallet(privateKey: string | null | undefined): Promise<AccountServiceWallet | undefined> {
  if (!privateKey) return undefined;
  const { privateKeyToAccount } = await import('viem/accounts');
  const account = privateKeyToAccount(privateKey as `0x${string}`);
  return { account, signMessage: (a) => account.signMessage(a) };
}

/** What the wallet's 0G account holds. Null: it has none; undefined: nobody here says. */
async function accountMoney(ag: AgenticID): Promise<number | null | undefined> {
  // Without a broker the settings are read once, not again in search of one.
  const cfg = await ag.attestorConfig().catch(() => null);
  if (!cfg?.sandbox_broker) return undefined;
  const account = await within(4000, ag.sandboxAccount(), undefined);
  return account && (account.balanceMicros ?? account.leftMicros ?? undefined);
}

/** What the questions about a 0G account need of this command line. Exported for the tests. */
export async function accountIoOf(ag: AgenticID, ctx: CommandContext, ask: (q: string) => Promise<string>, irq?: Interrupt): Promise<AccountIo> {
  const wallet = await payingWallet(ctx.env.privateKey);
  if (!wallet) throw new CliError('WALLET_REQUIRED', 'this needs your owner key, and none is set', { remedy: '`login` sets it' });
  return {
    ag,
    ask,
    say,
    wallet,
    accountService: async () => accountServiceOf(ag, accountServiceFromEnv()),
    // The address is printed too: no browser is no error.
    openUrl: (url) => { openPage(url); },
    ...(irq ? { interruptible: <T>(wait: (signal: AbortSignal) => Promise<T>) => untilEsc(irq, wait) } : {}),
  };
}

/** A wait that Esc ends, with the keys and the history set aside. */
export async function untilEsc<T>(irq: Interrupt, wait: (signal: AbortSignal) => Promise<T>, rl: object | null = activeRl): Promise<T> {
  const ac = new AbortController();
  irq.streaming = ac;
  const restore = historyAside(rl);
  try {
    return await duringWait(() => wait(ac.signal));
  } finally {
    restore?.(true);
    irq.streaming = null;
  }
}

/** Where a start or a reset ends whose account may have been opened or paid into on the way. */
const AS_IT_IS = 'the agent stays as it is';

/** Before a start or a reset paid from the 0G account: that there is one, and that it can pay. False: the command ends. */
async function accountSteps(ag: AgenticID, ask: (q: string) => Promise<string>, ctx: CommandContext, irq: Interrupt): Promise<boolean> {
  const hourlyMicros = ag.sandboxOffer().then((o) => o.hourlyMicros, () => null);
  const io = await accountIoOf(ag, ctx, ask, irq);
  const behind = await accountBehind(io, { ask: true });
  if (behind.kind !== 'account') return behind.kind === 'unreadable';
  return (await accountWaySteps(io, behind, hourlyMicros)) !== null;
}

const whoPaysReads = (ag: AgenticID): Promise<WhoPaysReads> => readWhoPays({
  sandboxOffer: () => ag.sandboxOffer(),
  sandboxAccount: () => ag.sandboxAccount(),
  nativeBalance: () => ag.nativeBalance(),
  agent: { estimateCosts: () => ag.agent.estimateCosts() },
  depositBalance: () => availableBalance(ag),
}, loadConfig().payFrom ?? null);

/** Who pays for a new agent's sandbox, and whether its owner is asked about a card for its storage ('may open': signing in
 *  for it may open the account). Null: the deploy ends. */
async function deployPayFrom(ag: AgenticID, ask: (q: string) => Promise<string>, ctx: CommandContext, irq: Interrupt): Promise<{ payFrom: '0g-account' | 'deposit'; askCard: 'no' | 'yes' | 'may open' } | null> {
  const cardFrom = (account: { keyId?: string | null }): 'yes' | 'may open' => (account.keyId === null ? 'yes' : 'may open');
  const reads = (await brokerOf(ag)) ? await whoPaysReads(ag) : null;
  for (let round = 0; round < 2; round++) {
    const payFrom = reads ? await pickPayFrom({ ask, say }, reads) : 'deposit';
    if (payFrom === 'deposit' || !reads) {
      const [walletWei, depositWei] = reads ? [reads.walletWei, reads.depositWei]
        : await Promise.all([ag.nativeBalance().catch(() => null), availableBalance(ag)]);
      if (walletWei === 0n && canPayNow('deposit', { account: null, depositWei }) === false) {
        const a = ctx.env.privateKey ? await addressOf(ctx.env.privateKey) : '';
        say(`your wallet ${a.slice(0, 6)}…${a.slice(-4)} holds 0 OG: send it some for fees and the deposit, then deploy again\n`);
        return null;
      }
      if (reads) saveConfig({ payFrom });
      // Without a broker nobody says whether an account stands behind the wallet: the card is asked about.
      return { payFrom, askCard: !reads ? 'may open' : reads.account === null || reads.account === 'unreadable' ? 'no' : cardFrom(reads.account) };
    }
    const io = await accountIoOf(ag, ctx, ask, irq);
    const behind = await accountBehind(io, { ask: true });
    if (behind.kind === 'none') continue;
    if (behind.kind === 'account' && !(await accountWaySteps(io, behind, reads.hourlyMicros))) return null;
    saveConfig({ payFrom });
    return { payFrom, askCard: behind.kind === 'account' ? cardFrom(behind.account) : 'no' };
  }
  return null;
}

async function resetPayFrom(o: {
  ag: AgenticID;
  ask: (q: string) => Promise<string>;
  given: '0g-account' | 'deposit' | null;
  row: { sandboxId?: string; payFrom?: '0g-account' | 'deposit' | null };
}): Promise<'0g-account' | 'deposit'> {
  if (!o.given && o.row.sandboxId) return o.row.payFrom ?? 'deposit';
  if (!o.given && !(await brokerOf(o.ag))) return 'deposit';
  const payFrom = o.given ?? await pickPayFrom({ ask: o.ask, say }, await whoPaysReads(o.ag));
  saveConfig({ payFrom });
  return payFrom;
}

// LEGACY(framework-migration): re-exported for the tests.
export { frameworkNeedsToolModels } from '../settings';

async function deployWizard(ag: AgenticID, attestorUrl: string, ask: (q: string) => Promise<string>, ctx: CommandContext, irq: Interrupt): Promise<Session | null> {
  const framework = AGENT_FRAMEWORK;
  say('\n');

  // Only offer models the agent can actually run: chatbots only (the router
  // also lists image/audio models), and function-calling ones — a chat-only
  // model deploys "successfully" and then fails EVERY turn, with no way to
  // fix it in-CLI (feedback.md F14).
  knownProviders = await ag.agent.refreshProviders({ maxAgeMs: PROVIDERS_STAND_MS });
  const provider = await pickInferenceProvider(ask, loadConfig().inferenceProvider ?? '0g-compute');
  const definition = knownProviders.find((entry) => entry.id === provider)!;
  await ag.agent.assertProviderSupported(provider, { maxAgeMs: PROVIDERS_STAND_MS });
  const caps = await cachedModelCaps(ag, provider);
  const models = caps.filter((model) => model.chat)
    // LEGACY(framework-migration): the framework test, always true for 0g-harness.
    .filter((model) => !frameworkNeedsToolModels(framework) || model.tools)
    .map((model) => model.id);
  let model: string;
  if (!models.length && !definition.modelCatalog) {
    model = (await ask(`${provider} model id (required): `)).trim();
    if (!model) throw new CliError('BAD_FLAG', 'model is required');
  } else {
    if (!models.length) throw new CliError('UNKNOWN', `no compatible models advertised for ${framework} on ${provider}`);
    model = await askChoice(ask, '\nmodels', 'model', models.map((id) => ({ id })), 0);
  }

  const name = (await ask(`name [chat-${framework}]: `)).trim() || `chat-${framework}`;

  // Mint-only: register the agent on chain without spinning up (or paying
  // for) a container. It lands Offline; `reset`/`start` brings it online
  // later. The prepaid-balance gate and the inference key only matter when a
  // container is actually provisioned, so skip both in mint-only mode.
  const provision = !(await ask('bring it online now (start a container)? [Y/n]: ')).trim().toLowerCase().startsWith('n');

  const way = provision ? await deployPayFrom(ag, ask, ctx, irq) : null;
  if (provision && !way) { say('deploy cancelled — nothing was created\n'); return null; }
  const payFrom = way?.payFrom ?? null;
  const storageCardMicros = way && way.askCard !== 'no'
    ? await askStorageCardAtDeploy({ ask, attestorConfig: () => ag.attestorConfig(), mayOpen: way.askCard === 'may open' }) : null;
  const payer = storageCardMicros ? await payingWallet(ctx.env.privateKey) : undefined;
  const accountService = payer ? accountServiceFromEnv() : null;
  const giver = payer ? { wallet: payer, ...(accountService ? { service: accountService } : {}) } : undefined;
  // The card has to be in force when the container boots. Signing in for it
  // takes longest and needs no agent: it begins here, unless it may open an
  // account, which nobody wants from a deploy that ends before the mint.
  const signedIn = giver && way?.askCard === 'yes' ? signInGiver(ag, giver) : undefined;
  const apiKey = provision ? (await pickModelKey(provider, keyPrompt(ask), { optional: mayGoKeyless(provider) })) ?? undefined : undefined;
  if (provision && !(await ensureOwnerReady(ag, ask, payFrom ?? undefined, 'create', 'deploy', ctx))) {
    if (payFrom === '0g-account') return null;
    throw new CliError('WALLET_REQUIRED', 'deploy cancelled — prepaid balance too low', { remedy: 'run `deposit`, then `deploy` again' });
  }
  let deployMax: { limit: number; image: string } | 'none' | undefined;
  if (provision && payFrom === '0g-account') {
    deployMax = await sayAccountPrice(ag, say);
    if (deployMax === 'none') { say('deploy cancelled — nothing was created\n'); return null; }
  }
  say(`\ndeploying ${name} (${framework} · ${model})${provision ? ` — paid from the ${payFrom === '0g-account' ? '0G account' : 'sandbox deposit'}` : ' — mint only'}…\n`);
  let given: Promise<AgentStorageStatus> | undefined;
  let before: Promise<LifecycleBaseline> | undefined;
  let asked: LifecycleBaseline | undefined;
  let minted: string | undefined;
  const { deployment: dep, agentId } = await deployWithInference(ag, {
    name, provider, model, provision, apiKey, payFrom: payFrom ?? undefined,
    ...(typeof deployMax === 'object' ? { maxHourlyMicros: deployMax.limit, sealedImage: deployMax.image } : {}),
    ...(storageCardMicros && giver ? {
      giveCard: (sealId: `0x${string}`) => (given = giveCard(ag, sealId, giver, {
        capMicros: storageCardMicros, signedIn, onStep: (step) => { if (step === 'opened') say(`${OPENED}\n`); },
      })),
    } : {}),
    onMinted: (id, sealId) => {
      minted = id;
      say(`minted agentId ${id}\n`);
      before = lifecycleBaseline(attestorUrl, sealId);
      before.catch(() => undefined);
    },
    beforeStart: async (at) => {
      if (given && at.card) await cardBeforeStart({ say }, given, { agentId: at.agentId, sealId: at.sealId, capMicros: storageCardMicros, card: at.card });
      asked = await before;
    },
  }).catch((e) => {
    if (minted) say(`agent ${minted} is minted but its container was not started — try again with: start ${minted}\n`);
    throw e;
  });
  if (!provision) {
    say(`minted agentId ${agentId} — offline (no container). Bring it online with: reset ${agentId}\n`);
    return null;
  }
  say(`${minted ? '' : `minted agentId ${agentId} — `}waiting for the container (usually 10 to 40 seconds; Esc stops waiting, not the deploy)…\n`);
  const reads = entryReads(ag, attestorUrl, dep.sealId, agentId);
  const r = await waitRunningInterruptible(irq, attestorUrl, dep.sealId, agentId, asked, asked && 'start');
  if (!r) { say(`the deploy goes on — enter it later with: use ${agentId}\n`); return null; } // Esc: only the wait ends
  if (apiKey) void ag.credentials.resyncModelKey(dep.sealId, { agentUrl: r.url }).catch(() => undefined);
  noteDroppedKeys(); // above the entry card, not inside it
  // Enter through attach so a fresh deploy gets the same entry card
  // (avatar / gas / status) as `use`; only the wizard knows the framework.
  const s = await attach(ag, attestorUrl, agentId, ask, { sealId: dep.sealId, url: r.url, reads });
  s.framework = framework;
  if (!s.agentSeal) s.agentSeal = dep.agentSealAddr;
  return s;
}

/** The reason of a container's last `warning` report, cleaned for one line;
 *  null for any other report or none. */
export function warningOf(status: { level: string; reason: string | null } | null | undefined, id: string | null = null): string | null {
  if (!status || status.level !== 'warning' || !status.reason) return null;
  const line = status.reason.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  const refused = storageWarningWords(line, { id });
  const shown = refused ? refused.lead : line;
  return shown.length > 200 ? `${shown.slice(0, 199)}…` : shown;
}

/**
 * The entry card's lines (beside the avatar): who the agent is, its phase,
 * sealId, gas, a warning, and how to go on. No container URL: that is the
 * session's own address for the agent, not one the owner uses. Exported for
 * the tests.
 */
export function sessionCardFields(c: {
  agentId: string; name?: string | null; phase: string; sealId: string; gasWei: bigint | null; walletPaysSaves?: boolean;
  warning: string | null; connected: boolean; failure?: string;
  /** When the container reported the warning (ISO time); `now` for the tests. */
  warningAt?: string; now?: number;
  /** How the agent's storage card stands, as the listing row carries it (null: not read). */
  storage?: { state: string; endsAt: number | null } | null;
}): string[] {
  const fields = [
    `agent ${c.agentId}${c.name ? ` · ${c.name}` : ''}`,
    `phase    ${c.phase}`,
    `sealId   ${c.sealId.slice(0, 10)}…${c.sealId.slice(-6)}`,
  ];
  if (c.gasWei != null) fields.push(`gas      ${og(c.gasWei)} (agentSeal — ${c.walletPaysSaves === false ? 'its allowance pays its saves' : 'fund with /topup'})`);
  if (c.storage) {
    const watch = storageWatchWords({ id: c.agentId, state: c.storage.state, endsAt: c.storage.endsAt, needed: c.walletPaysSaves === false, now: c.now });
    if (watch) fields.push(`warning  ⚠ ${inSessionWords(watch, c.agentId)}`);
  }
  if (c.warning) {
    // The container's last report, which can be older than the gas above:
    // when it was made, and, for a wallet that held too little, what it
    // holds now (the warning clears at the agent's next commit).
    const at = Date.parse(c.warningAt ?? '');
    const age = Number.isFinite(at) ? ` (reported ${agoText(at, c.now ?? Date.now())})` : '';
    const had = /(\d+(?:\.\d+)?) OG/.exec(c.warning)?.[1];
    const topped = had && c.gasWei != null && Number(c.gasWei) / 1e18 > Number(had) + 1e-9
      ? ` — it holds ${og(c.gasWei)} now; this clears at its next commit` : '';
    fields.push(`warning  ${c.warning}${age}${topped}`);
  }
  if (c.connected) {
    fields.push('type to chat · /help for commands · Esc interrupts a turn');
  } else {
    if (c.failure) fields.push(`last error: ${c.failure}`);
    fields.push(c.phase === 'stopped'
      ? '→ /start to bring it back'
      : c.phase === 'deploying'
        ? '→ still deploying — a bare Enter shows its phase'
        : '→ /reset to recreate its container');
  }
  return fields;
}

type RuntimeCosts = Awaited<ReturnType<AgenticID['agent']['runtimeCosts']>>;

interface EntryReads {
  art: Promise<string[] | null>;
  costs: Promise<RuntimeCosts | null>;
}

interface FreshAgent { sealId: `0x${string}`; url: string; reads: EntryReads }

async function costsOf(ag: AgenticID, agentId: string): Promise<RuntimeCosts | null> {
  return /^\d+$/.test(agentId) ? ag.agent.runtimeCosts(BigInt(agentId)).catch(() => null) : null;
}

function entryReads(ag: AgenticID, attestorUrl: string, sealId: string, agentId: string): EntryReads {
  return {
    art: process.stdout.isTTY && !process.env.NO_COLOR ? fetchAvatarLines(attestorUrl, sealId) : Promise.resolve(null),
    costs: costsOf(ag, agentId),
  };
}

async function attach(ag: AgenticID, attestorUrl: string, refInput: string, ask: (q: string) => Promise<string>, fresh?: FreshAgent): Promise<Session> {
  const ref = parseAgentRef(refInput);
  const early: Session | undefined = fresh && { ag, attestorUrl, sealId: fresh.sealId, agentId: refInput, phase: 'running' };
  const connecting = early && fresh ? connectSession(early, fresh.url) : undefined;
  connecting?.catch(() => undefined);
  // Your own agents first: their rows say all there is, the container's last
  // report too. The public listing is read for an agent that is none of them,
  // or when yours could not be read (undefined).
  const own = await ag.agent.listMyDeployments().then((rs) => { noteRunning(rs); return rs; }).catch(() => undefined);
  const mine = own && pickRow(ref, refInput, own);
  const row = mine ?? pickRow(ref, refInput, await ag.agent.listDeployments());
  if (!row) {
    throw new CliError('AGENT_NOT_FOUND', `agent ${cleanCell(refInput)} does not exist on this attestor`, {
      remedy: listRemedy(),
    });
  }
  // A session is keyed by the agentId: an agent without one yet (still being
  // minted, or its deploy failed before the mint) is entered once it has it.
  if (row.agentId === undefined || row.agentId === null) {
    const prefix = sealPrefixOf(row.sealId);
    throw new CliError('AGENT_NOT_READY', row.phase === 'failed'
      ? `agent ${prefix} has no agentId — its deploy stopped before the mint`
      : `agent ${prefix} has no agentId yet — it is still being minted`, {
      remedy: row.phase === 'failed'
        ? shellTo(`retry ${prefix}`, 'resume it')
        : `${cmdStep('list')} shows its agentId once minted; then ${cmdStep('use <agentId>')}`,
    });
  }
  const agentId = String(row.agentId);
  // The session is the owner's cockpit — a foreign agent's public surface is
  // L1 `hello <id>`. Undetermined ownership (listing fetch failed) enters
  // anyway; the attestor's auth still guards every owner action.
  if (own && !mine) {
    throw new CliError('AGENT_NOT_FOUND', `agent ${agentId} is not yours`, {
      remedy: shellTo(`hello ${agentId}`, 'see its public surface'),
    });
  }

  // `use` selects the agent in ANY phase — lifecycle stays explicit inside
  // the session (/start, /reset). Only a running agent gets a connection.
  const url = row.phase === 'running' ? row.url : undefined;
  const joined = url && early?.sealId === row.sealId ? early : undefined;
  const s: Session = joined ?? {
    ag, attestorUrl, sealId: row.sealId, agentId,
    phase: row.phase ?? 'unknown',
    sandboxId: row.url ? sbid(row.url) : undefined,
    // The attestor row remembers which harness this agent runs (deploy-time
    // iData binding) — nobody should have to. Feeds the chat model selector
    // and the reset default; legacy rows (pre-column) come through null and
    // fall back to the old ask-once flow.
    framework: row.framework ?? undefined,
  };
  s.framework ??= row.framework ?? undefined;
  // The agent's card: its own pixel avatar (the attestor renders it from the
  // sealId — the exact image its AgentCard carries), its balances and the
  // container's last report. Each read degrades to absence on failure.
  const reads = joined && fresh
    ? { ...fresh.reads, costs: fresh.reads.costs.then((costs) => costs ?? costsOf(ag, agentId)) }
    : entryReads(ag, attestorUrl, row.sealId, agentId);
  const [art, rc, balance, failure] = await Promise.all([
    reads.art,
    reads.costs,
    availableBalance(ag),
    url
      ? (joined && connecting ? connecting : connectSession(s, url)).then(() => { s.conversation = conversationAhead(s); return undefined; })
      : failureReasonOf(attestorUrl, row.sealId),
    mine && reads.costs.then((costs) => {
      s.card = { gasWei: costs ? costs.sealGasWei : null };
      return noteWhoPaysSaves(s, mine.storage);
    }),
  ]);
  // A running agent can still report a warning, e.g. its data not reaching
  // chain because the agentSeal wallet cannot pay: the card says so.
  const avail = rc ? balance : null;
  s.card = {
    ...s.card,
    name: row.name,
    gasWei: rc ? rc.sealGasWei : null,
    prepaidWei: rc ? rc.prepaidBalanceWei : null,
    availableWei: avail,
    runwayMin: rc ? accountRunway(rc, undefined, avail) : null,
    warning: mine ? warningOf(mine.containerStatus, agentId) : null,
    storage: mine ? mine.storage : null,
    warningAt: mine ? mine.containerStatus?.at : undefined,
  };
  s.payFrom = mine ? mine.payFrom ?? null : null;
  s.payer = mine ? mine.placement?.payer ?? null : null;
  s.avatar = art;
  if (failure) s.failure = failure;
  setSurface('shell'); // a direct `0g-agentdna <agent>` is in the shell from here
  return s;
}

/** The entry card at the plain prompt (no view pins the card there): the
 *  avatar beside the agent's fields. */
function printEntryCard(s: Session): void {
  const d = s.card ?? {};
  const connected = s.phase === 'running' && !!s.url;
  const fields = sessionCardFields({ agentId: s.agentId, name: d.name, phase: s.phase, sealId: s.sealId, gasWei: d.gasWei ?? null, walletPaysSaves: d.walletPaysSaves, warning: d.warning ?? null, connected, failure: s.failure, warningAt: d.warningAt, storage: d.storage ?? null });
  out('\n');
  // On a terminal the fields wrap at words; beside the avatar while at least
  // 28 columns are left for them.
  const cols = process.stdout.isTTY ? (process.stdout.columns || 80) : Infinity;
  const beside = s.avatar && cols - 22 >= 28 ? s.avatar : null;
  const cardRows = wrapCard(fields, beside ? cols - 22 : cols - 3);
  if (beside) {
    for (let i = 0; i < Math.max(beside.length, cardRows.length); i++) {
      // The avatar's cells are the CLI's own colour codes (svgPixelLines):
      // written as they are; the fields are cleaned.
      term(`  ${beside[i] ?? ' '.repeat(16)}   `);
      out(`${cardRows[i] ?? ''}\n`);
    }
  } else {
    for (const f of cardRows) out(`  ${f}\n`);
  }
  out('\n');
}

/** The entry card's field lines, wrapped at words to `width` columns: a
 *  field's further rows line up under its value (`gas      1.2 OG (…`).
 *  Exported for the tests. */
export function wrapCard(fields: readonly string[], width: number): string[] {
  if (!Number.isFinite(width)) return [...fields];
  const rows: string[] = [];
  for (const f of fields) {
    const key = /^[A-Za-z]+ {2,}/.exec(f)?.[0].length ?? 0;
    if (key && width - key >= 16) {
      const parts = wrapWords(f.slice(key), width - key);
      parts.forEach((p, i) => rows.push(`${i ? ' '.repeat(key) : f.slice(0, key)}${p}`));
    } else {
      rows.push(...wrapWords(f, width));
    }
  }
  return rows;
}

/** The session's first line, wrapped at words on a terminal. */
function sessionHeader(s: Session): string {
  const line = `agent ${s.agentId} session — ${s.phase} · ${hostOf(s.attestorUrl)}`;
  return process.stdout.isTTY ? wrapWords(line, (process.stdout.columns || 80) - 1).join('\n') : line;
}

/** The last recorded container failure reason, if any (public detail). */
async function failureReasonOf(attestorUrl: string, sealId: `0x${string}`): Promise<string | undefined> {
  try {
    const d = (await (await fetch(`${attestorUrl}/deployment/${sealId}`)).json()) as {
      container_stage?: { state?: string; reason?: string };
    };
    return d.container_stage?.state === 'failed' ? d.container_stage?.reason : undefined;
  } catch {
    return undefined;
  }
}

/** LEGACY(framework-migration): what a reset does to an agent on a retired
 *  framework, as one line; '' for any other agent, and for one whose
 *  framework the attestor still offers (`offered`, GET /config: an attestor
 *  before 0.6.0, where the reset keeps the agent on it). */
export function retiredFrameworkNote(framework: string | null | undefined, offered: readonly string[] = []): string {
  if (!framework || framework === AGENT_FRAMEWORK || framework === 'dsh' || offered.includes(framework)) return '';
  return `this agent runs on ${framework}, which is retired: the reset moves it to ${AGENT_FRAMEWORK}, ` +
    'keeping its persona, memory, skills and files (other files are kept in its skills as legacy-' + framework + ')\n';
}

/** LEGACY(framework-migration): that line, the attestor asked only about a retired framework. */
async function retiredNote(framework: string | null | undefined, attestorUrl: string): Promise<string> {
  return retiredFrameworkNote(framework) && retiredFrameworkNote(framework, await offeredFrameworks(attestorUrl));
}

// ── L2: session REPL ─────────────────────────────────────────────────────────

// LEGACY(framework-migration): "on another framework" in chat, the /reset "retired
// framework" clause, prime in /think and /cancel, openclaw in /compact.
export const L2_HELP_FULL = `session commands
  <anything else>         chat with the agent — Esc or Ctrl-C interrupts the
                          turn in flight (the runtime cancels server-side);
                          at a question a command asks, they cancel it
  (several lines)         a paste stays one message, sent with the next
                          Enter and never run as a command; a line ending
                          in \\ or Option/Alt+Enter goes on to a new line.
                          Backspace at a line's start joins the line before;
                          Ctrl-C or Esc with text in the box clears it
  (while it works)        the input stays on screen (framed at the bottom,
                          a status line above it saying what the agent does
                          and Esc to stop); the reply prints above it and
                          what you type stays on screen. Enter on 0g-harness
                          main session steers: the message goes into the turn,
                          read before its next model call ("waiting for the
                          agent" until then); not in the middle of a long
                          command. If the turn ends first, the agent answers
                          it next, shown here. Tab queues instead ("next
                          turn"), sent as the next message when the turn
                          ends (Esc puts it back to edit instead); ↑ on an
                          empty prompt takes the newest queued one back to
                          edit. A command alone on its line never goes to
                          the agent: one that only reads (/files, /tasks,
                          /inbox, …) runs at once, any other when the turn
                          ends; Tab completes it. A message in another
                          session or on another framework waits for the next
                          turn. AGENTDNA_INK=off keeps the plain prompt line
                          instead of the frame; AGENTDNA_LIVE_PROMPT=off
                          prints turns as a plain stream
  (the card)              in the framed view the agent's card is pinned
                          above the input: name, the session chat goes to,
                          status, its wallet (gas for its commits) and the
                          prepaid sandbox balance with about how long it
                          lasts the agents running now, and what needs you
                          (a low wallet, the runtime's last warning); read
                          again every minute and after /topup. A session
                          switch changes only the session's name on it;
                          entering another agent brings its own
  (on entering)           the conversation of the main session, whole (up to
                          ${CONVERSATION_MAX} messages), above the prompt; scroll back to read
                          it. Another agent comes on a new screen
  (status)                2 notices · 1 new file: notices waiting to print
                          and files the agent left that are not saved yet
                          (on the card, or in the prompt)
  (bare Enter)            refresh this agent's phase from the attestor (in
                          the framed view its card shows it)
  /hello [full]           identity, serve-proof verification, services one
                          per line, owner routes on one line by kind; full
                          prints every field of every service and route
  /balance                this agent's agentSeal gas + the account prepaid
  /allowance [dollars] [from=…]
                          what this agent may spend a month from a 0G
                          account, today on its storage; bare: how it stands
  /storage [open]         where this agent's data is kept, how much and until
                          when; open makes its storage account and prints the
                          line to send to whoever pays; /storage accept
                          <offer id> takes an allowance that was offered
  /topup [og]             fund this agent's agentSeal gas (bare: asks how
                          much; Enter cancels)
  /start                  start (only from stopped)
  /stop                   stop the running container
  /reset                  recreate the container on 0g-harness (one on a
                          retired framework is converted; asks the key; also
                          clears the local chat history)
  /settings [k=v …]       the owner's configuration document: which model
                          this agent thinks with, and how hard. Bare shows it;
                          model=… provider=… thinking=low|high|max
                          others=<json> merge into it and write it back
                          (owner-signed). A running agent takes it at once
                          (its runtime restarts with it); a stopped one at its
                          next start. On 0g-harness, bare /settings says
                          which versions run; /settings versions lists the
                          ones the trust registry has, and sealed=<hash>
                          harness=<hash> pin them. /settings subagents picks
                          the models subagents may run on (a tab per
                          provider; a key asked for where one is missing);
                          turning subagents on with none named asks the same
  /cred [sub …]           this agent's credentials — same as \`cred <id>\` in
                          the manager: bare lists, set <name> [k=v …], rm,
                          connect, disconnect, reveal <name> on|off, pending,
                          approve|deny [<id>], log [n], presets. The agent
                          writes [[credential:<name>]] where a key goes;
                          sealed fills it in on the way out.
                          A request the agent waits on (to read a value, to get
                          a credential, to be connected) comes up here at the
                          prompt; your answer goes back to the agent
  /think [low|high|max|default]
                          reasoning depth for thinking models (glm etc.).
                          A running 0g-harness 0.2.1 or later whose model
                          takes a level: this CLI session's messages use it
                          from the next one (main and other sessions),
                          with no signature and no restart; default goes
                          back to the saved level, /settings thinking=…
                          saves one. Otherwise: shorthand for /settings
                          thinking=…, written to the owner's document
                          (owner-signed); a running agent restarts its
                          framework to take it, a stopped one takes it at
                          its next start. prime also takes it per message.
                          No arg shows the level in use
  /clear                  wipe the agent's conversation and start fresh —
                          chain-tracked memory (what the agent chose to keep)
                          is untouched; that is the difference from /reset
  /compact                compact the agent's conversation in place — older
                          history becomes a summary, the newest part stays
                          as it is (openclaw ~20K tokens, 0g-harness its
                          newest item), and the conversation goes on (unlike
                          /clear). One or more model calls; can take
                          minutes. 0g-harness, and openclaw 2026.7.1 or later
  /restart harness|sealed restart one layer of the agent's runtime in place:
                          the harness process (the conversation stays), or
                          sealed itself (the agent is away for about one
                          start); either picks up version changes. 0g-harness
  /merge [status]         on a clone (0g-harness): take in what its upstream,
                          the agent it was cloned from, changed since — its
                          persona, skills and memory — without losing this
                          agent's own changes. The agent merges what both
                          sides changed as a task (its questions show up in
                          /tasks); the result is committed on chain. Esc
                          stops following, not the merge; /merge again
                          follows it. status: the upstream's newest version
                          against the one last merged, and the last merge.
                          Entering a clone's session says when its upstream
                          has a newer version
  /sessions               on 0g-harness: your sessions (* = the one chat goes
                          to; main is the default one). /sessions new [title]
                          opens one and switches to it; /sessions switch
                          <#|id|title|main> switches (# from the list, newest
                          first); /sessions fork [id] copies a session's
                          conversation into a new one; /sessions main goes
                          back to main. In the framed view a bare /sessions
                          opens the task and session list (as /tasks), and
                          /sessions switch picks one in a drawer (↑↓, Enter
                          switches); /sessions list prints the list.
                          A switch starts a new screen (the old one goes up
                          into the scrollback) and prints that session's
                          conversation, whole. Every session shares the
                          agent's memory, skills and persona; only the
                          conversation is its own
  /activities             on 0g-harness: everything that runs or ran on the
                          agent — your turns, the turns it opened itself,
                          background commands and subagents — with who did
                          each (BY) and who asked (FOR)
  /tasks [sub …]          on 0g-harness: tasks — pieces of work the agent
                          runs in a session and workspace of their own (at
                          most four at once) and ends with a record: a
                          question, an action for you, or a report. /tasks
                          lists them (all: archived too; in the framed view
                          a bare /tasks lists tasks and sessions grouped —
                          needs you, running, finished, put away, sessions
                          — Enter answers or opens a row, a archives; what
                          you type in a task put away reopens it); new
                          <prompt> hands one over and takes you into it;
                          show <id> prints its state and records; input
                          <id> [next] <text> answers or steers it (next:
                          its next turn); cancel <id> stops its run;
                          archive <id> puts it away. An id can be a unique
                          start of one.
                          A task looks like a session: what you type goes
                          to it, Esc stops its run, /sessions or /tasks
                          switch away while it carries on.
                          A question or an action rings and prints as the
                          agent records it, and stays on the card above the
                          input until you answer (/answer); a run's end
                          prints at the next prompt (a report, a failure,
                          or stopped without a result); entering lists what
                          still waits on you. A browser hand-off in a task
                          opens its standby page as one in your turn does
  /answer [task]          on 0g-harness: answer what a task asks you — the
                          oldest waiting question, or that task's: its
                          options to choose from (↑↓, Enter), or other… for
                          your own words; ? shows why it asks. It opens by
                          itself when a task asks and you are at the prompt
                          (or watching that task)
  /proposals [sub …]      on 0g-harness: changes to the agent's skills it
                          drafted from its hired work. /proposals lists
                          them; show <id> prints the change, its basis and
                          the effect expected; approve <id …> applies them
                          (several together: all or none); reject <id>
                          closes one; revert <id> puts the skills an
                          applied one changed back; auto on|off applies a
                          proposal as soon as its checks pass, with a
                          notice instead of a review (setting
                          skillProposalsAutoApply; off by default); one
                          that changes plugin code always waits for your
                          review
  /tasks                  elsewhere: this session's long tasks with live
                          status — on agents with the responses transport a
                          chat turn survives dropped connections and keeps
                          running. On an older 0g-harness the same as
                          /activities
  /result [id]            re-attach to a task (default: latest): prints a
                          finished one, follows a running one live; on
                          0g-harness also a subagent's answer or a command's
                          status
  /steps [id] [full]      0g-harness: how a turn went (default: latest), or a
                          task (task-…): each model call with its tokens and
                          time, each tool call with what it ran and its
                          result; full prints every line
  /output <id>            0g-harness: what a background command printed
                          (ids from /activities); reading leaves it to the
                          agent too
  /cancel [id|all]        stop tasks — the brake for orphaned turns: Esc only
                          cancels a turn THIS connection started (on
                          0g-harness and prime it interrupts the agent-wide
                          current turn), so after a dropped stream /cancel
                          is the way to stop what survived. Bare form stops
                          everything this session knows to be in flight
                          (newest first); with an id, just that one —
                          /result <id> adopts an id into the session first.
                          Session memory starts empty after a CLI restart or
                          /back + use. On 0g-harness an id can be anything
                          /activities lists, and /cancel all stops everything
                          running on the agent
  /inbox [all]            notices: what the agent said on its own
                          (0g-harness) — a background job finished, a
                          reminder came due. A notice prints above the
                          prompt as it arrives, and what came while you were
                          away prints when you enter. Bare: unread ones;
                          all: the ones you've seen too. /notices is the same
  /schedules              the reminders the agent set for itself
                          (0g-harness)
  (drag a file in)        a file dragged into the terminal, or a pasted path to
                          one, goes with the message you are typing: images in
                          it, other files uploaded as below. Only files under
                          your home, /Volumes and the temp folders; a path in
                          backquotes stays text (0g-harness)
  /attach [path …|clear]  files and images for your next message (0g-harness):
                          an image goes with the message (when the model takes
                          images, as its provider's model list says — else it
                          is saved as a file the agent is told about), any
                          other file is uploaded to the agent's ~/inbox first
                          and the message names its path. Bare lists what is
                          staged. Images: 8 per message, 10 MiB each, 32 MiB
                          together; a file: 25 MiB
  /files [inbox]          files the agent left for you, in its ~/outbox (or,
                          with inbox, files you sent, in its ~/inbox) —
                          container-local, lost on a reset (0g-harness). In
                          the framed view (and with Ctrl-O) they open in a
                          drawer over the input: ↑↓ choose, Enter saves one
                          to ~/agentdna/<agent>/outbox and takes it off the
                          agent, Esc closes. New ones are counted on the card
                          (checked when a turn ends and every 30 s)
  /files auto [on|off]    whether new files are saved by themselves, each
                          taken off the agent once saved (this CLI's setting,
                          for every agent; off by default). Never over a
                          different file; over 50 MiB: skipped and said so
  /download <name> [path] save one to the current directory (or path) and,
                          when the agent left it, take it off the agent; never
                          overwrites: a taken name gets -1, -2, … Names from
                          your own files: inbox/<name> (kept there). At most
                          50 MiB
  /agentlog [n]           agent process log, last n lines (owner-only)
  /signatures [n]         what the agent signed as itself and what the runtime
                          refused, last n (owner-only; 0g-harness)
  /startuplog [n]         sealed runtime startup log, last n lines
  /use [id]               another of your agents, from here: this session is
                          left and that one entered on a new screen, in its
                          main session; bare: pick one (↑↓, Enter)
  /back  (or /unuse)      return to the manager
  /quit                   exit`;

/** The key a session's upstream read is kept under for this CLI run. */
const upstreamKey = (s: Session): string => `${s.attestorUrl}|${s.agentId}`;

/** A line that ticks above the prompt while a wait runs (TTY only): `clear`
 *  before printing a line, `stop` at the end. */
function waitTicker(label: () => string): { clear(): void; stop(): void } {
  const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
  let spin = 0;
  let shown = false;
  const clear = (): void => {
    if (!shown) return;
    if (activeInk) activeInk.status(null);
    else term('\r\x1b[2K');
    shown = false;
  };
  const timer = process.stdout.isTTY
    ? setInterval(() => {
        spin = (spin + 1) % SPIN.length;
        const line = cleanCell(`${SPIN[spin]} ${label()}`);
        if (activeInk) activeInk.status(line);
        else term(`\r\x1b[2K  ${line}`);
        shown = true;
      }, 1000)
    : null;
  return { clear, stop: () => { if (timer) clearInterval(timer); clear(); } };
}

/**
 * `/merge` and `/merge status` on the session's agent (docs/clone-merge.md).
 * `/merge` checks on chain that the agent is a clone that may merge, starts a
 * merge on its container (or follows the one already running) and follows it
 * until it ends; Esc stops following, not the merge, and so does a question
 * of the merge task (answered in /tasks). `/merge status` prints the chain's
 * view of the upstream and the container's last merge.
 */
async function mergeCommand(
  s: Session,
  irq: Interrupt,
  seat: (failure: string, reclaimedHint: string, leavesWhat?: string) => Promise<'reclaimed' | 'left' | null>,
  statusOnly: boolean,
): Promise<void> {
  if (!/^\d+$/.test(s.agentId)) { out(`agent ${s.agentId} is not minted yet — it has no upstream\n`); return; }
  const agentId = BigInt(s.agentId);
  const key = upstreamKey(s);
  const readUpstream = async () => {
    const info = await s.ag.agent.upstreamOf(agentId);
    rememberUpstream(key, info);
    return info;
  };
  if (statusOnly) {
    try {
      const info = await readUpstream();
      out(`${upstreamStatusLine(info, s.agentId)}\n`);
      if (info.sourceAgentId === null) return;
    } catch (e) {
      out(`upstream    could not be read from chain (${cleanCell(plainError(e))})\n`);
    }
    if (!s.url) { out(`last merge  the agent is ${s.phase}; its container keeps the last merge — /start first\n`); return; }
    try {
      const st = await s.ag.agent.upstreamMergeStatus(s.url, agentId);
      const lines = st ? mergeStatusLines(st, Date.now() / 1000) : ['last merge  none on this container — /merge starts one'];
      for (const l of lines) out(`${l}\n`);
    } catch (e) {
      out(`${mergeErrorLine(e, s.framework)}\n`);
    }
    return;
  }

  // LEGACY(framework-migration): an agent on a retired framework.
  if (s.framework && !isHarnessFramework(s.framework)) {
    out(`upstream merge needs the 0g-harness framework; this agent runs ${cleanCell(s.framework)}\n`);
    return;
  }
  // The chain says first whether there is anything to merge from: a read
  // that fails leaves the decision to the container, which checks the same.
  const info = await readUpstream().catch(() => null);
  if (info?.sourceAgentId === null) { out(`agent ${s.agentId} is not a clone — it has no upstream to merge from\n`); return; }
  if (info?.mergeAllowed === false) {
    out(`upstream agent ${info.sourceAgentId}'s clone policy does not let you merge from it — its owner decides that\n`);
    return;
  }
  if (!s.url) { out(`agent is ${s.phase} — a merge runs in the agent's container; /start first\n`); return; }

  // A merge already under way (from here or another window): follow it.
  let first: MergeStatus | null = null;
  const last = await s.ag.agent.upstreamMergeStatus(s.url, agentId).catch(() => null);
  if (last && !mergeEnded(last.state)) {
    out('a merge is already running — following it\n');
    first = last;
  } else {
    try {
      first = await s.ag.agent.mergeUpstream(s.url, agentId, clientInstanceId);
    } catch (e) {
      // a merge is a seat-gated POST — a displaced 409 is a seat event
      if (await routeTaskFailure(out, seat, e, '', 'retry /merge') !== 'raw') return;
      first = mergeInProgressOf((e as Error).message);
      if (!first) { out(`${mergeErrorLine(e, s.framework)}\n`); return; }
      out('a merge is already running — following it\n');
    }
  }

  const url = s.url;
  const start: MergeStatus = first;
  let cur = start;
  const t0 = Date.now();
  const ticker = waitTicker(() => `${mergeStepWord(cur)}… (${Math.floor((Date.now() - t0) / 1000)}s · Esc stops following, not the merge)`);
  const ac = new AbortController();
  irq.streaming = ac;
  const restore = historyAside(activeRl);
  let end: MergeFollowEnd;
  try {
    end = await duringWait(() => followMerge(start, {
      read: async () => {
        const st = await s.ag.agent.upstreamMergeStatus(url, agentId);
        if (st) cur = st;
        return st;
      },
      taskState: s.client?.getTask ? async (id) => (await s.client!.getTask!(id)).state : undefined,
      print: (l) => { ticker.clear(); out(`${l}\n`); },
      signal: ac.signal,
    }));
  } finally {
    ticker.stop();
    restore?.(true);
    irq.streaming = null;
  }
  // A merge was started or followed: it may commit (here or later, in the
  // background), so the upstream is read again next time.
  if (end.how !== 'ended' || end.status.state !== 'failed') rememberUpstream(key, null);
  switch (end.how) {
    case 'ended':
      break;
    case 'needs-you':
      out(`the agent has a question about the merge — /tasks show ${cleanCell(end.taskId)} reads it, /tasks input ${cleanCell(end.taskId)} <answer> answers it; /merge follows the merge again\n`);
      break;
    case 'stopped':
      out('\n(stopped following — the merge goes on; /merge status shows where it stands, /merge follows it again)\n');
      break;
    case 'lost':
      out(`lost track of the merge: ${end.why} — /merge status shows where it stands\n`);
      break;
  }
}

async function sessionRepl(s: Session, ask: (q: string) => Promise<string>, irq: Interrupt, ctx: CommandContext): Promise<void> {
  setAgentAtHand(s.agentId, true); // cred/settings messages name /cred, /settings
  // The 0G router's model catalog, read ahead (it can take seconds): /settings subagents opens with it.
  if (process.stdout.isTTY) void cachedModelCaps(s.ag, '0g-compute').catch(() => undefined);
  // From the second agent entered on, each comes on a new screen; the first
  // keeps what the shell printed, up in the scrollback (under the Ink view the
  // screen starts empty, so the card and the input sit at its foot). Chat goes
  // to its main session.
  if (agentsEntered++ > 0) newScreen();
  else activeInk?.startScreen();
  // A clone whose upstream has a version it has not merged says so, once
  // the session's prompt can take a notice (below): the chain is read once
  // per agent and the answer kept for this CLI run; nothing on a read
  // error, and nothing waits for it.
  // LEGACY(framework-migration): the framework test.
  const upstreamRead = /^\d+$/.test(s.agentId) && (!s.framework || isHarnessFramework(s.framework))
    ? cachedUpstream(upstreamKey(s), () => s.ag.agent.upstreamOf(BigInt(s.agentId)))
    : null;
  // Esc at the idle prompt = stop whatever this agent is doing server-side.
  // Throttled: hammering Esc must not queue N interrupts.
  // Displaced seat (occupancy.go): WeChat semantics — this window bows
  // out; Enter claims the seat back. Defined at session scope (the Esc brake
  // below, the command dispatch, and the chat turn all share it). `leavesWhat`
  // distinguishes the chat turn ("leaves the session" — it returns) from the
  // task paths ("leaves the seat with the other client" — this window stays
  // open, it just stops driving the agent).
  // A seat prompt pending flag: while displacedSeat's ask() is on screen,
  // the brake must stay quiet — firing it then would print "send a message
  // to take the seat back" UNDER a prompt that is already waiting, and
  // following that advice would answer the prompt instead of sending.
  let seatPromptPending = false;
    const displacedSeat = async (
      failure: string,
      reclaimedHint: string,
      leavesWhat = 'leaves the session',
    ): Promise<'reclaimed' | 'left' | null> => {
      if (!displacedFailure(failure)) return null;
      seatPromptPending = true;
      try {
        out(`\n⚠ this agent is now driven by another client\n`);
        // Cancelling the question leaves the seat, as any answer but Enter does.
        const takeBack = (await ask(`press Enter to take the seat back (anything else ${leavesWhat}): `).catch((e: unknown) => {
          if (isCancelled(e)) return 'cancelled';
          throw e;
        })).trim();
        if (takeBack === '') {
          try {
            if (s.url) { await s.ag.agent.claimAgent(s.url, BigInt(s.agentId), clientInstanceId); out(`seat reclaimed — ${reclaimedHint}\n`); return 'reclaimed'; }
          } catch (e) {
            out(`reclaim failed: ${(e as Error).message}\n`);
          }
        }
        out(`no live connection to reclaim — \`use ${s.agentId}\` re-enters\n`);
        return 'left';
      } finally {
        seatPromptPending = false;
      }
    };

  // At the prompt its line goes above it, and the prompt stays.
  const brakeTarget = (): { interrupt?: () => Promise<{ aborted: boolean; note?: string }> } | null | undefined => {
    const c = s.client;
    const id = s.sessionId;
    if (!c || !id || id === 'owner-chat') return c;
    if (isTaskSession(id)) {
      if (!c.getTask || !c.cancelTaskRun) return c;
      return {
        interrupt: async () => {
          const t = await c.getTask!(id);
          if (t.state !== 'working' && t.state !== 'queued') return { aborted: false, note: `the task is ${t.state}` };
          await c.cancelTaskRun!(id);
          return { aborted: true };
        },
      };
    }
    if (!c.cancelSession) return c;
    return { interrupt: async () => ({ aborted: !!(await c.cancelSession!(id)).cancelled }) };
  };
  irq.brake = makeBrake(brakeTarget, (l) => (atPrompt ? printAbovePrompt(l.replace(/^\n+/, '')) : out(l)), displacedSeat, () => seatPromptPending);
  // What the agent says on its own (notices: a background job finished, a
  // reminder came due) and the files it leaves arrive at any time. At the
  // session prompt they print above the prompt; during a command, a chat
  // turn or any other question they wait for the next session prompt, so
  // they never land inside a reply, and the prompt counts them meanwhile.
  let atPrompt = false;
  const held: Array<{ text: string; shown: () => void; notices: number; files: number; raw: boolean }> = [];
  const terminal = !!activeRl?.terminal;
  // New files from the agent are saved by themselves (on a terminal, unless
  // /files auto off): checked when a turn ends and every 30 s.
  // Off unless the owner turned it on (/files auto on): the files drawer
  // (Ctrl-O, /files) saves the ones the owner picks.
  let filesAuto = loadConfig().filesAuto === 'on';
  const outbox: OutboxSync | null = terminal && /^\d+$/.test(s.agentId)
    ? makeOutboxSync({
        agentId: s.agentId,
        list: () => s.client!.listFiles!('outbox'),
        download: (name) => s.client!.downloadFile!('outbox', name),
        auto: () => filesAuto,
        // The session may have been entered while stopped: resolve the
        // connected client's capability at each call, not only at entry.
        remove: (name, sha256) => s.client?.acknowledgeFile
          ? s.client.acknowledgeFile(name, sha256)
          : Promise.resolve('unsupported' as const),
      })
    : null;
  let waitingNow: WaitingRecord[] = [];
  let finishedNow = 0;
  const lastStep = new Map<string, string>();
  const credFrom = new Map<string, string>();
  const credStopped = new Set<string>();
  const boxOpened = new Set<string>();
  let watching: string | null = null;
  let askingFor: string | null = null;
  let credFor: string | null = null;
  const pinPlan = (t: { state?: string; plan?: HarnessTaskPlan }): void => {
    const p = t.plan;
    activeInk?.setPlan(!p || (t.state !== undefined && planEnded(t.state)) ? null : () => planLines(p, 5, Date.now()));
  };
  function onStep(session: string, d: AgentActivityDetail): void {
    if (d.tool && /seal_credential_request$/.test(d.tool) && d.result && !d.result.is_error) {
      const id = /"auth_req_id"\s*:\s*"(0x[0-9a-fA-F]+)"/.exec(d.result.text)?.[1];
      if (id) credFrom.set(id, session);
      if (id && !credStopped.has(id) && watching && session === watching && !credFor && !askingFor) {
        credStopped.add(id);
        credFor = watching;
        irq.streaming?.abort();
      }
    }
    if (!d.tool || d.result) return;
    const target = toolTarget(d.tool, d.arguments?.text);
    lastStep.set(session, cleanCell(`${toolName(d.tool)}${target ? ` ${target}` : ''}`).slice(0, 60));
  }
  const checkBoxes = (): void => {
    if (!activeInk || outRedirect || activeInk.drawerOpen || activeInk.typing) return;
    if (atPrompt) {
      const id = nextBox();
      if (id) activeInk.submit(`/answer ${id}`);
    } else if (watching && !askingFor && !credFor && waitingNow.some((w) => w.task === watching && !boxOpened.has(`${w.task}#${w.record.id}`))) {
      askingFor = watching;
      irq.streaming?.abort();
    }
  };
  const boxTimer = setInterval(checkBoxes, 2000);
  boxTimer.unref?.();
  const nextBox = (): string | undefined => {
    const fresh = waitingNow.filter((w) => !boxOpened.has(`${w.task}#${w.record.id}`));
    const pick = fresh.find((w) => w.task === s.sessionId) ?? fresh[0];
    if (!pick) return undefined;
    boxOpened.add(`${pick.task}#${pick.record.id}`);
    return pick.task;
  };
  const tabTitle = (): void => {
    if (!process.stdout.isTTY || outRedirect) return;
    const t = [`agent ${s.agentId}`, waitingNow.length ? `${waitingNow.length} need you` : '', finishedNow ? `${finishedNow} finished` : ''].filter(Boolean).join(' · ');
    try { process.stdout.write(`\u001b]2;${t.replace(/[\u0000-\u001f\u007f]/g, '')}\u0007`); } catch { /* no title */ }
  };
  const taskTitles = new Map<string, string>();
  const askLine = (w: WaitingRecord): string => {
    const name = taskTitles.get(w.task) || `task ${shortIds([cleanCell(w.task)])[0]}`;
    const head = cleanCell(textArg(objArg(w.record.arguments).headline));
    return `${name} ${w.record.tool === 'request_action' ? 'needs you to act' : 'asks you'}${head ? `: ${head}` : ''} — /answer`;
  };
  const counts = (): PromptCounts => ({
    notices: held.reduce((n, h) => n + h.notices, 0),
    files: held.reduce((n, h) => n + h.files, 0) + (outbox?.unseen() ?? 0),
    asks: waitingNow.length,
    done: finishedNow,
  });
  const screen: SessionScreen = {
    prompt: (busy) => sessionPromptText(s.agentId, sessionLabel(s), busy, terminal ? counts() : { notices: 0, files: 0 }),
    turn: null,
    turnRan: false,
  };
  s.screen = screen;
  // Under the Ink view the counts are on its status row, the agent in its footer.
  // Its footer also says when the agent is not running, and the way out.
  // The agent's card is pinned above the input (it holds the counts, the
  // phase and the session's name then); the footer, the keys alone.
  if (activeInk) {
    activeInk.context = {
      agent: () => `agent ${s.agentId} · ${sessionName(s)}`,
      session: () => sessionName(s),
      // Notices on the card; files as the footer's badge (Ctrl-O).
      counts: () => promptStatus({ ...counts(), files: 0, asks: 0 }).replace(/^ · /, ''),
      // Files waiting on the agent (what Ctrl-O lists), else the new ones counted.
      files: () => outbox?.waiting() ?? counts().files,
      state: () => {
        const note = phaseNote(s.phase, s.failure);
        return s.stale ? `${note ? `${note} · ` : ''}attestor unreachable` : note;
      },
      card: () => ({ ...agentCardView({ agentId: s.agentId, phase: s.phase, failure: s.failure, stale: s.stale, card: s.card, operator: s.operator, payFrom: s.payFrom }), asks: waitingNow.map(askLine) }),
      keys: () => (isTaskSession(s.sessionId) ? `typing goes to the task${s.sessionTitle ? ` "${cleanCell(s.sessionTitle)}"` : ''} · Esc stops its run · /answer · Tab completes` : ''),
      commands: () => L2_WORDS,
    };
    activeInk.refresh();
  }
  // The conversation so far, whole; at the plain prompt the agent's card
  // follows it (no view pins it there).
  await showConversation(s, s.conversation);
  s.conversation = undefined;
  if (!activeInk) {
    printEntryCard(s);
    out(`${sessionHeader(s)}\n`);
    for (const a of agentCardView({ agentId: s.agentId, phase: s.phase, failure: s.failure, stale: s.stale, card: s.card, operator: s.operator, payFrom: s.payFrom }).alerts) out(`⚠ ${a}\n`);
  }
  // What the prompt counts changed: the prompt on screen says so.
  const recount = (): void => {
    if (activeInk) activeInk.refresh();
    else if (atPrompt) (ask as Ask).retitle?.(`\n${screen.prompt(false)}`);
    else screen.turn?.refresh();
  };
  // Above the prompt now, or held for the next one. raw: the shell's own
  // text (a link in it), its parts cleaned where it was made.
  const show = (text: string, shown: () => void, what: { notices?: number; files?: number; raw?: boolean }): void => {
    if (atPrompt) {
      printAbovePrompt(text);
      shown();
      return;
    }
    held.push({ text, shown, notices: what.notices ?? 0, files: what.files ?? 0, raw: !!what.raw });
    recount();
  };
  // What the agent waits on the owner for (a task's question, a hand-off):
  // in the turn on screen too, not held for the next prompt.
  const showNow = (text: string): void => {
    if (!atPrompt && screen.turn) screen.turn.note(text);
    else show(text, () => undefined, { notices: 1 });
  };
  // Task questions and run ends, hand-offs from any of the agent's turns
  // (taskNotices.ts), on the same feed as the notices.
  const ring = (): void => {
    if (activeInk) activeInk.bell();
    else if (process.stdout.isTTY) process.stdout.write('\u0007');
  };
  const work = makeWorkWatch({
    notify: (text, urgent) => {
      if (urgent && /^\n?◆ task /.test(text)) ring();
      if (urgent) showNow(text);
      else show(text, () => undefined, { notices: 1 });
    },
    ownSession: () => s.sessionId ?? 'owner-chat',
    agentUrl: () => s.url,
    updated: (t) => {
      if (t.id === s.sessionId && ('plan' in t || 'state' in t)) pinPlan(t);
    },
    planned: (session, entries) => {
      if (session === (s.sessionId ?? 'owner-chat') && Array.isArray(entries)) { const p = { entries: entries as HarnessTaskPlan['entries'], updated_at: Math.floor(Date.now() / 1000) }; activeInk?.setPlan(() => planLines(p, 5, Date.now())); }
    },
    stepped: (session, d) => onStep(session, d),
    changed: () => {
      waitingNow = work.waiting();
      finishedNow = work.finished();
      tabTitle();
      checkBoxes();
      for (const w of waitingNow) {
        if (taskTitles.has(w.task) || !s.client?.getTask) continue;
        taskTitles.set(w.task, '');
        s.client.getTask(w.task).then((t) => { taskTitles.set(w.task, cleanCell(t.title ?? '')); recount(); }, () => undefined);
      }
      recount();
    },
  });
  const inbox = makeInboxFeed((text, shown, count) => show(text, shown, { notices: count }), work);
  void upstreamRead?.then((info) => {
    const line = info && upstreamNotice(info);
    if (line) show(`\n${line}\n`, () => undefined, {});
  });
  // Under the Ink view the footer follows the phase while the agent is not
  // running: re-read quietly while the prompt is up (connecting once it runs).
  let phaseBusy = false;
  const phaseTimer = activeInk
    ? setInterval(() => {
        if (!atPrompt || s.client || phaseBusy) return;
        phaseBusy = true;
        refreshSession(s, 'never').then(
          () => inbox.follow(s.client),
          () => { s.stale = true; activeInk?.refresh(); },
        ).finally(() => { phaseBusy = false; });
      }, PHASE_POLL_MS)
    : null;
  phaseTimer?.unref();
  // The card's balances and the container's last report, read again every
  // minute under the view (the phase has its own reads).
  let cardBusy = false;
  const cardTimer = activeInk
    ? setInterval(() => {
        if (cardBusy) return;
        cardBusy = true;
        readCard(s).then(() => activeInk?.refresh(), () => undefined).finally(() => { cardBusy = false; });
      }, CARD_POLL_MS)
    : null;
  cardTimer?.unref();
  // While the prompt is idle and the agent is believed running, its phase is
  // re-read now and then (one attestor read), so a stop made elsewhere shows
  // without a key press. Not during a turn or a command; slower after errors.
  let phaseWait = PHASE_WATCH_MS;
  let phaseWatch: NodeJS.Timeout | null = null;
  const watchPhase = (): void => {
    phaseWatch = setTimeout(() => {
      void (async () => {
        let ok = true;
        if (atPrompt && s.client) {
          try {
            const d = (await (await fetch(`${s.attestorUrl}/deployment/${s.sealId}`, { signal: AbortSignal.timeout(10_000) })).json()) as { phase?: string };
            if (d.phase && d.phase !== 'running' && atPrompt && s.client) {
              // Under the Ink view its footer says so (refreshSession redraws it).
              await refreshSession(s, 'never');
              if (s.phase !== 'running' && !activeInk) printAbovePrompt(phaseMovedText(s.phase));
            }
          } catch { ok = false; }
        }
        phaseWait = nextPhaseWait(phaseWait, ok);
        if (phaseWatch) watchPhase();
      })();
    }, phaseWait);
    phaseWatch.unref();
  };
  if (terminal || activeInk) watchPhase();
  // An interrupted turn sends nothing on its own: what was queued during it
  // comes back to be edited at the next prompt.
  screen.interrupted = (extra: readonly string[] = []): string => {
    // A message with a dragged file comes back with the file staged and its
    // name where the path was (`[image: cat.png]`), as when it was sent.
    const attached: string[] = [];
    const form = (text: string): string => {
      if (!s.client?.uploadFile) return text;
      const parts = findDroppedFiles(text);
      if (!parts.some((p) => typeof p !== 'string')) return text;
      const r = stageDropped(parts, (s.attached ??= []), (one) => attached.push(cleanCell(one.name)));
      return 'refused' in r ? text : r.text;
    };
    const n = (ask as Ask).recallAll?.(extra, form) ?? 0;
    const files = attached.length ? `, ${attached.join(', ')} attached` : '';
    return n ? `(${n === 1 ? 'your message is' : `${n} of your messages are`} back to edit, not sent${files} — Enter sends)` : '';
  };
  // What waited prints before the prompt comes up.
  const flushHeld = (): void => {
    for (const h of held.splice(0)) {
      if (h.raw) term(h.text);
      else out(h.text);
      h.shown();
    }
  };
  const links = supportsHyperlinks();
  // The files saved by themselves in this session, for /files.
  const savedHere: string[] = [];
  let outboxChecking = false;
  const checkOutbox = (): void => {
    if (!outbox || outboxChecking || !s.client?.listFiles || !s.client.downloadFile) return;
    outboxChecking = true;
    outbox.check().then((events) => {
      for (const e of events) if (e.kind === 'saved') savedHere.push(cleanCell(e.name));
      for (const e of events) show(renderOutboxEvent(e, links), () => undefined, { files: e.kind === 'saved' ? 1 : 0, raw: true });
      recount();
    }, () => undefined /* an agent without downloads, or unreachable: the next check */)
      .finally(() => { outboxChecking = false; });
  };
  // The files drawer (Ctrl-O, /files under the view): what the agent left,
  // newest first; Enter saves the chosen one to the agent's folder here and
  // takes it off the agent; Esc closes it.
  const openFiles = async (): Promise<void> => {
    const view = activeInk;
    if (!view || !outbox) return;
    if (!s.client?.listFiles || !s.client.downloadFile) { printAbovePrompt('(this agent hands over no files: its framework has no files route — 0g-harness does)'); return; }
    let files: AgentFile[] = [];
    let note = 'reading them…';
    let reading = true;
    let busy = false;
    view.openDrawer({
      title: `files from agent ${s.agentId}`,
      hint: '↑↓ · Enter saves · Esc',
      // While the list is being read the note says so; then an empty one says it is empty.
      get empty() { return reading ? '' : 'nothing from the agent yet'; },
      items: () => files.map((f) => {
        const at = Date.parse(f.mtime);
        return { label: f.name, detail: `${size(f.bytes)} · ${Number.isFinite(at) ? agoText(at, Date.now()) : '-'}` };
      }),
      note: () => note,
      pick: (i) => {
        const f = files[i];
        if (!f || busy) return;
        busy = true;
        note = `saving ${f.name}…`;
        view.refresh();
        outbox.save(f).then((path) => {
          files = files.filter((x) => x !== f);
          note = `saved to ${tildePath(path)}`;
          savedHere.push(cleanCell(f.name));
          printAbovePrompt(renderOutboxEvent({ kind: 'saved', name: f.name, bytes: f.bytes, path }, links).replace(/\n$/, ''));
        }, (e: unknown) => {
          note = `could not save ${f.name}: ${(e as Error).message}`;
        }).finally(() => { busy = false; recount(); view.refresh(); });
      },
    });
    try {
      files = await s.client.listFiles('outbox');
      outboxNames = files.map((f) => f.name);
      outbox.listed(files);
      note = '';
    } catch (e) {
      note = `could not read them: ${(e as Error).message}`;
    }
    reading = false;
    recount();
    view.refresh();
  };
  onCtrlO = () => { void openFiles(); };
  const outboxTimer = outbox ? setInterval(checkOutbox, OUTBOX_POLL_MS) : null;
  outboxTimer?.unref();
  checkOutbox();
  // A friendly message that hides WHICH failure happened costs a whole
  // debugging round trip: "no headers ever arrived" and "the stream was cut
  // mid-way" have different causes and used to print identically. Append the
  // transport in use and the runtime's own error identity.
  const failureDetail = (e: unknown, transport: string): string => {
    const err = e as { name?: string; message?: string; cause?: { code?: string; message?: string; name?: string } };
    const code = err?.cause?.code ?? err?.cause?.name ?? err?.name ?? '';
    const msg = err?.cause?.message ?? err?.message ?? '';
    return ` [${transport}${code ? ` · ${code}` : ''}${msg && msg !== code ? ` · ${msg.slice(0, 80)}` : ''}]`;
  };
  const messages: ChatMessage[] = [];
  // Requests the agent waits on are put in front of the owner here, at the
  // prompt; what the owner decided goes to the agent as the next message.
  const credLater = new Set<string>();
  const queued: string[] = [];
  /** The /stop that comes next was agreed to with an allowance, and /start follows it. */
  let restarts = false;
  /**
   * One entry as the session's command: 'next' once a command ran, 'back'
   * for /back, 'chat' when it goes to the agent (`message`: a multiline document or ordinary
   * pasted text). Run from the prompt, and while a turn runs for
   * a command that only reads (busyEntries).
   */
  const runCommand = async (line: string, message: boolean): Promise<'next' | 'back' | 'chat'> => {
    let chat = false;
    // A command ends with `continue`: this loop runs once, so that ends it.
    do {
    commands: {
    if (message) break commands;
    if (line === '/back' || line === '/unuse') { out('← back to manager\n'); return 'back'; }
    if (line === '/use' || line.startsWith('/use ')) {
      // Another of the owner's agents, from here: this session is left and
      // that one entered on a new screen (enterSession). Checked first, so a
      // wrong id is said here.
      let ref = line.slice('/use'.length).trim();
      try {
        if (!ref) {
          let rows: HomeAgent[] | null = null;
          let failed = false;
          const reading = s.ag.agent.listMyDeployments().then((r) => { rememberMine(r); rows = r.map(homeAgentOf); activeInk?.refresh(); }, () => { failed = true; activeInk?.refresh(); });
          if (!activeInk) {
            await reading;
            for (const r of homeRows(rows, { ...plainPaint(), max: HOME_AGENTS })) term(`${r}\n`);
            out('usage: /use <agentId|sealId>\n');
            continue;
          }
          ref = (await agentDrawer(activeInk, { rows: () => rows, note: () => (failed ? 'could not read your agents' : rows ? '' : 'reading…'), here: s.agentId })) ?? '';
          if (!ref) continue;
        }
        const row = await myRow(s.ag, ref);
        if (row.agentId === s.agentId) { out(`already in agent ${row.agentId}\n`); continue; }
        switchTo = row.agentId;
        return 'back';
      } catch (e) {
        if (isCancelled(e)) { out('cancelled\n'); continue; }
        const p = explainError(e);
        out(`error: ${p.message}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`);
        continue;
      }
    }
    if (line === '/quit' || line === '/exit') { await quitShell(0); }
    if (line === '/help' || line.startsWith('/help ')) {
      // By group; one command's entry; everything.
      const topic = line.slice('/help'.length).trim();
      const w = wrapWidth();
      if (!topic) out(`${sessionHelpShort(Number.isFinite(w) ? w : undefined)}\n`);
      else if (topic === 'all') for (const l of helpRows(L2_HELP_FULL, w)) out(`${l}\n`);
      else {
        const e = helpEntries(L2_HELP_FULL, topic);
        if (e) for (const l of helpRows(e, w)) out(`${l}\n`);
        else out(`no command ${cleanCell(topic)} — \`/help\` lists them\n`);
      }
      continue;
    }

    try {
      if (line === '/hello' || line.startsWith('/hello ')) {
        const view = line.slice('/hello'.length).trim();
        if (view && view !== 'full') { out('usage: /hello [full]\n'); continue; }
        if (s.phase !== 'running' || !s.url) { out(`agent is ${s.phase} — not reachable; /start or /reset first\n`); continue; }
        await showHello(s.ag, s.url, { full: view === 'full', more: '/hello full' });
        continue;
      }
      if (line === '/balance') {
        // Agent-focused: this agent's own evolution-gas (agentSeal) balance,
        // with the account-level prepaid alongside for context. The provider's
        // effective view (debt/queued fees) rides along when it says less is
        // spendable than the chain shows — same lines as the L1 `balance`.
        await readCard(s, true).catch(() => undefined);
        let effErr: string | null = null;
        const [rc, eff] = await Promise.all([
          s.ag.agent.runtimeCosts(BigInt(s.agentId)),
          s.ag.getEffectiveBalance().catch((e: Error) => { effErr = e.message; return null; }),
        ]);
        out(walletPaysLine(s.card?.walletPaysSaves));
        out(`agentSeal gas   : ${og(rc.sealGasWei)}  (${s.agentSeal ?? '?'})  — /topup [amount OG]\n`);
        const op = await operatorOf(s);
        if (op) {
          out(`sandbox — run and paid for by its operator ${op}, not from your prepaid balance\n`);
        } else if (s.payFrom === '0g-account') {
          const price = accountPhasePrice(s.phase, s.card?.hourlyMicros, s.card?.stoppedHourlyMicros, s.payer ?? s.card?.payer);
          out(price
            ? `sandbox — ${price}, not from your sandbox deposit\n`
            : `sandbox — paid by the hour from the 0G account ${s.payer ? shortAddress(s.payer) : '(payer unknown)'}, not from your sandbox deposit\n`);
        } else {
          out('you — your prepaid account, pays the sandbox by the hour\n');
          moneyBlock(rc.prepaidBalanceWei, eff, effErr);
        }
        out('account-level details: `balance` in the manager\n');
        continue;
      }
      if (/^\/(allowance|storage)(\s|$)/.test(line)) {
        if (await operatorRuns(s)) continue;
        const wallet = await payingWallet(ctx.env.privateKey);
        await (line.startsWith('/allowance') ? allowanceOp : storageOp)({
          ag: s.ag, ask, say: (t) => out(inSessionWords(t, s.agentId)),
          findRow: async (ref) => (await findAgentRow(s.ag, ref)) ?? null,
          ...(wallet ? { wallet } : {}),
          signsIn: async () => signsInToAccount(await accountIoOf(s.ag, ctx, ask, irq)),
          accountServiceFromEnv,
          run: (lines) => {
            restarts = lines.length > 1;
            queued.unshift(restarts ? '/stop' : '/start');
          },
        }, [String(s.agentId), ...line.split(/\s+/).slice(1)]);
        continue;
      }
      if (line === '/topup' || line.startsWith('/topup ')) {
        if (!s.agentSeal) {
          // Not learned from deploy//hello yet — the chain has it regardless
          // of phase (set-once at mint), so a stopped agent tops up fine.
          try {
            const sealAddr = await s.ag.agent.getAgentSeal(BigInt(s.agentId));
            if (!sealAddr || /^0x0{40}$/.test(sealAddr)) throw new Error('zero');
            s.agentSeal = sealAddr;
          } catch {
            out(`cannot resolve agent ${s.agentId}'s agentSeal from chain — is the mint complete?\n`);
            continue;
          }
        }
        // A money question has no default: Enter cancels it.
        const given = line.split(/\s+/)[1];
        const amountWei = given ? parseOgAmount(given) : await askAmount(ask, '  top up how much OG? [Enter cancels]: ');
        if (amountWei === null) { out('top-up cancelled\n'); continue; }
        const seal = s.agentSeal;
        if (given && !(await confirmImpact([`send ${ogAmount(amountWei)} OG from your wallet to agent ${s.agentId}'s own wallet ${seal}: it pays the agent's on-chain commits and cannot be taken back`]))) { out('top-up cancelled\n'); continue; }
        // The transaction and its receipt: a wait, keys set aside (plain prompt).
        await duringWait(async () => {
          const tx = await s.ag.agent.topUpAgentSeal(seal, amountWei);
          out(`sending ${ogAmount(amountWei)} OG to agent ${s.agentId}'s gas wallet ${seal} (tx ${tx}, waiting…)\n`);
          // Parity with L1 `deposit`: return only once the chain agrees, so an
          // immediate /balance shows the new number (feedback.md S2).
          await s.ag.agent.waitForTransaction(tx);
          const rc = await s.ag.agent.runtimeCosts(BigInt(s.agentId)).catch(() => null);
          out(rc ? `confirmed — agentSeal gas now ${og(rc.sealGasWei)}\n` : 'confirmed\n');
          // The card's balances follow at once.
          if (rc) { const avail = await availableBalance(s.ag); Object.assign((s.card ??= {}), { gasWei: rc.sealGasWei, prepaidWei: rc.prepaidBalanceWei, availableWei: avail, runwayMin: accountRunway(rc, undefined, avail) }); }
          activeInk?.refresh();
        });
        continue;
      }
      if (line === '/stop') {
        const thenStart = restarts;
        restarts = false;
        if (s.phase !== 'running' || !s.sandboxId) { out(`agent is ${s.phase} — nothing to stop\n`); continue; }
        if (await operatorRuns(s)) continue;
        if (!thenStart && !(await confirmImpact([`stop agent ${s.agentId}'s sandbox: ${runningText(await workRunning())}; /start brings it back with its data`]))) { out('not stopped\n'); continue; }
        out(`stopping agent ${s.agentId}…\n`);
        try {
          const r = await waitStopInterruptible(irq, (signal) => s.ag.agent.stop(s.sealId, s.sandboxId, { wait: 'stopped', signal }));
          if (r == null) continue;
          s.phase = r.phase || 'stopped';
          s.url = undefined;
          s.client = undefined;
          if (thenStart && r.phase === 'stopped') queued.unshift('/start');
          out(r.phase === 'stopped' ? `agent ${s.agentId} stopped.${thenStart ? '' : ' /start brings it back.'}\n` : `${stopEndedText(s.agentId, r.phase)}\n`);
        } catch (e) {
          if (e instanceof StopRefusedError) { out(stopRefusedText(s.agentId, e.reason, 'run `/stop` again')); continue; }
          if (e instanceof StopTimedOutError) { out(stopRefusedText(s.agentId, null, '`list` in the manager shows when it is through')); continue; }
          throw e;
        }
        continue;
      }
      if (line === '/start') {
        if (s.phase === 'deploying') await refreshSession(s, 'never').catch(() => undefined);
        if (s.phase === 'running') { out('already running\n'); continue; }
        if (s.phase === 'deploying') {
          out('it is starting already — waiting for it…\n');
          const up = await waitRunningInterruptible(irq, s.attestorUrl, s.sealId, s.agentId, undefined, undefined, { underWay: true, inSession: true });
          if (!up) continue;
          await connectSession(s, up.url);
          out('running — type to chat\n'); continue;
        }
        if (s.phase !== 'stopped' || !s.sandboxId) { out(`agent is ${s.phase} — a plain start cannot revive it; use /reset\n`); continue; }
        const asked = await askAhead(s.ag, 'start', s);
        if (await operatorRuns(s)) continue;
        const info = await payWayRowOf(s.ag, s.sealId);
        if (!info.payFrom) { out("the agent's /deployment row does not say how its sandbox is paid for; try again\n"); continue; }
        if (info.payFrom === '0g-account' && !(await accountSteps(s.ag, ask, ctx, irq))) { out(`start cancelled — ${AS_IT_IS}\n`); continue; }
        const way = info.payFrom;
        const baseline = await baselineWhile(() => ensureOwnerReady(s.ag, ask, way, 'start', 'start', ctx), s.attestorUrl, s.sealId, asked);
        if (!baseline) { if (way !== '0g-account') out('start cancelled\n'); continue; }
        out('starting…\n');
        await s.ag.agent.start(s.sealId, s.sandboxId);
        const r = await waitRunningInterruptible(irq, s.attestorUrl, s.sealId, s.agentId, baseline, 'start', { inSession: true });
        if (!r) continue;
        await connectSession(s, r.url);
        out('running — type to chat\n'); continue;
      }
      if (line === '/reset') {
        // Every agent runs on 0g-harness; one on a retired framework is
        // converted at the boot this reset starts.
        // LEGACY(framework-migration): the retired-framework note.
        out(await retiredNote(s.framework, s.attestorUrl));
        if (await operatorRuns(s)) continue;
        const unsaved = !!(s.card?.warning && /not committed to chain/.test(s.card.warning));
        if (!(await confirmImpact([
          `reset agent ${s.agentId}: its sandbox is made again from what is on chain`,
          `- ${unsaved ? `its latest changes are NOT on chain yet and are lost (${s.card?.walletPaysSaves === false ? '/stop, then /start first: its allowance then pays for them' : '/topup first and let it commit'})` : 'changes not yet committed on chain are lost'}`,
          `- ${runningText(await workRunning())}`,
          '- it may ask for the model key, and clears this window\'s chat history',
        ]))) { out('not reset\n'); continue; }
        forgetAgentConversations(String(s.agentId));
        const asked = await askAhead(s.ag, 'reset', s);
        const plan = await resetInferencePlan(s.ag, s.sealId, factsAsked(asked, s.attestorUrl, s.sealId));
        const provider = plan.provider;
        await s.ag.agent.assertProviderSupported(provider, { sealId: s.sealId, maxAgeMs: PROVIDERS_STAND_MS });
        const key = await resetModelKey(s.ag.credentials, s.sealId, provider, keyPrompt(ask), await imagesReadTheSet(s.ag));
        const way = await resetPayFrom({ ag: s.ag, ask, given: null, row: { sandboxId: s.sandboxId ?? undefined, payFrom: (await payWayRowOf(s.ag, s.sealId)).payFrom } });
        if (way === '0g-account' && !(await accountSteps(s.ag, ask, ctx, irq))) { out(`reset cancelled — ${AS_IT_IS}\n`); continue; }
        const baseline = await baselineWhile(() => ensureOwnerReady(s.ag, ask, way, undefined, 'reset', ctx), s.attestorUrl, s.sealId, asked);
        if (!baseline) { if (way !== '0g-account') out('reset cancelled\n'); continue; }
        let sessionResetMax: { limit: number; image: string } | 'none' | undefined;
        if (way === '0g-account') {
          sessionResetMax = await sayAccountPrice(s.ag, out, s.card?.hourlyMicros ?? null);
          if (sessionResetMax === 'none') { out('reset cancelled — nothing was signed\n'); continue; }
        }
        await applyResetInference(s.ag, s.sealId, plan, out);
        out('resetting…\n');
        await s.ag.agent.reset(s.sealId, { provider, ...key, payFrom: way, ...(typeof sessionResetMax === 'object' ? { maxHourlyMicros: sessionResetMax.limit, sealedImage: sessionResetMax.image } : {}), onWarn: (w) => out(`⚠ ${w}\n`) });
        s.framework = AGENT_FRAMEWORK;
        const r = await waitRunningInterruptible(irq, s.attestorUrl, s.sealId, s.agentId, baseline, 'reset', { inSession: true });
        if (!r) continue;
        void s.ag.credentials.resyncModelKey(s.sealId, { agentUrl: r.url }).catch(() => undefined);
        await connectSession(s, r.url);
        messages.length = 0; out('back up — type to chat\n'); continue;
      }
      if (line === '/clear') {
        // Wipe the agent's persisted conversation (server-side) and this
        // window's local echo of it. Chain-tracked memory is untouched — that
        // is the difference between /clear and /reset. Frameworks whose
        // history is client-held answer 501; then clearing the local array IS
        // the clear.
        if (!s.url) { out(`agent is ${s.phase} — nothing to clear\n`); continue; }
        if (!(await confirmImpact(['wipe the agent\'s conversation: its history goes and cannot be brought back; what it keeps in memory stays']))) { out('not cleared\n'); continue; }
        try {
          const r = await s.ag.agent.clearConversation(s.url, BigInt(s.agentId), clientInstanceId);
          messages.length = 0;
          forgetAgentConversations(String(s.agentId));
          out(`${cleanCell(r.note ?? 'conversation cleared')}\n`);
        } catch (e) {
          // clear is a seat-gated POST — a displaced 409 is a seat event here too
          if (await routeTaskFailure(out, displacedSeat, e, '', 'retry /clear') !== 'raw') continue;
          const msg = (e as Error).message;
          if (/HTTP 501/.test(msg)) { messages.length = 0; out('history is client-held for this framework — local history cleared\n'); }
          else out(`clear failed: ${msg}\n`);
        }
        continue;
      }
      if (line === '/compact') {
        // Compact the agent's persisted conversation in place: older history
        // becomes a summary, the newest part stays verbatim, and the
        // conversation goes on (unlike /clear). The summary takes one or more
        // model calls — minutes on a long history — and the agent finishes it
        // even if this connection drops; the runtime log has the outcome. The
        // local echo is left alone: the server-side history is the one
        // compacted.
        if (!s.url) { out(`agent is ${s.phase} — nothing to compact\n`); continue; }
        out('compacting the conversation (one or more model calls; can take a few minutes)…\n');
        try {
          const r = await s.ag.agent.compactConversation(s.url, BigInt(s.agentId), clientInstanceId);
          out(`${cleanCell(r.note ?? 'conversation compacted')}\n`);
        } catch (e) {
          // compact is a seat-gated POST — a displaced 409 is a seat event;
          // every other 409 (e.g. "compact refused") stays a compact error
          if (await routeTaskFailure(out, displacedSeat, e, '', 'retry /compact') !== 'raw') continue;
          const msg = (e as Error).message;
          const status = Number(msg.match(/^compactConversation: HTTP (\d+):/)?.[1] ?? 0);
          const cause = (e as { cause?: { code?: string } }).cause?.code ?? '';
          // The agent's own 500 ("compact failed: …") is a final outcome.
          const failed = msg.match(/^compactConversation: HTTP 500: (compact failed: [\s\S]*)$/);
          // LEGACY(framework-migration): the reason is openclaw's (before 2026.7.1).
          // A 501 that names a reason (an older framework version) shows it.
          const why = msg.match(/^compactConversation: HTTP 501: [^(]*\(([\s\S]*)\)\s*$/)?.[1]?.split(': ').pop()?.trim();
          // Sent, but no answer: this side gave up waiting (Node's fetch, after
          // 300s: UND_ERR_HEADERS_TIMEOUT), the connection dropped, or a
          // gateway on the way gave up (the agent's own route never answers
          // 502/504). The agent goes on compacting regardless — unlike a
          // connection that never opened, where nothing started.
          const unanswered = status === 502 || status === 504 ||
            ['UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET', 'ECONNRESET'].includes(cause);
          // LEGACY(framework-migration): 501 comes from hermes, prime-agent and openclaw
          // before 2026.7.1.
          if (status === 501) out(`this agent's framework${s.framework ? ` (${s.framework})` : ''} does not support /compact${why ? ` (${why})` : ' yet'} — /clear starts fresh instead\n`);
          else if (status === 409) out(`compact refused: ${msg.replace(/^compactConversation: HTTP 409: /, '').trim()}\n`);
          else if (failed) out(`${failed[1].trim()}\n`);
          else if (unanswered) out(`no answer yet (${status ? `HTTP ${status} from a gateway on the way` : cause}); the agent may still be compacting — /startuplog shows the outcome (a "compact:" line). Wait for it before sending /compact again.\n`);
          else out(`compact failed: ${plainError(new Error(msg))}${cause ? ` (${cause})` : ''}\n`);
        }
        continue;
      }
      if (line === '/restart' || line.startsWith('/restart ')) {
        // Restart one layer of a 0g-harness runtime in place: the harness
        // process, or sealed itself (the loader starts it again). Either
        // picks up the owner's version picks and the trust registry's lists.
        const layer = line.split(/\s+/)[1];
        if (layer !== 'harness' && layer !== 'sealed') { out('usage: /restart harness|sealed\n'); continue; }
        if (!s.url) { out(`agent is ${s.phase} — nothing to restart; /start or /reset first\n`); continue; }
        const interrupted = runningText(await workRunning()).replace(' stop with it', ' are interrupted (tasks go on after it)');
        if (!(await confirmImpact([layer === 'sealed' ? `restart sealed: the agent is away for about one start; ${interrupted}` : `restart the harness: ${interrupted}; the conversation stays`]))) { out('not restarted\n'); continue; }
        try {
          const r = await s.ag.agent.restartRuntime(s.url, BigInt(s.agentId), layer, clientInstanceId);
          out(`${cleanCell(r.note ?? `restarting ${layer}`)}\n`);
        } catch (e) {
          // restart is a seat-gated POST — a displaced 409 is a seat event
          if (await routeTaskFailure(out, displacedSeat, e, '', 'retry /restart') !== 'raw') continue;
          const msg = (e as Error).message;
          const status = Number(msg.match(/^restartRuntime: HTTP (\d+):/)?.[1] ?? 0);
          const why = cleanCell(msg.replace(/^restartRuntime: HTTP \d+: /, '').trim());
          if (status === 404 || status === 501) out(`this agent cannot restart ${layer} in place${s.framework ? ` (${s.framework})` : ''}${status === 501 ? `: ${why}` : ''} — /stop then /start restarts the whole container\n`);
          else if (status === 503) out(`not now: ${why} — try again in a moment\n`);
          else out(`restart failed: ${msg}\n`);
        }
        continue;
      }
      if (line === '/merge' || line.startsWith('/merge ')) {
        // A clone takes in what its upstream changed since (docs/clone-merge.md).
        const arg = line.slice('/merge'.length).trim();
        if (arg && arg !== 'status') { out('usage: /merge [status]\n'); continue; }
        await mergeCommand(s, irq, displacedSeat, arg === 'status');
        continue;
      }
      if (line === '/agentlog' || line.startsWith('/agentlog ')) {
        if (!s.client?.logs) { out(s.client ? '(logs unavailable — owner key needed)' : `agent is ${s.phase} — /start or /reset first`); out('\n'); continue; }
        const n = Number(line.split(/\s+/)[1]) || 200;
        out(`${cleanStream(await s.client.logs({ tail: n }))}\n`); continue;
      }
      if (line === '/signatures' || line.startsWith('/signatures ')) {
        if (!s.url) { try { await refreshSession(s); } catch { /* gate below reports */ } }
        if (!s.url) { out(`no container yet (${s.phase}) — nothing to read; /start or /reset creates one\n`); continue; }
        const n = Number(line.split(/\s+/)[1]) || 20;
        try {
          const recs = (await s.ag.agent.signatures(s.url, BigInt(s.agentId))).slice(-n);
          out(recs.length ? `${recs.map(renderSignature).join('\n')}\n` : 'the agent has signed nothing as itself yet\n');
        } catch (e) {
          const msg = (e as Error).message;
          out(/HTTP 404/.test(msg)
            ? `this agent's runtime keeps no signature record${s.framework ? ` (${s.framework})` : ''} — only 0g-harness agents have one\n`
            : `signatures: ${msg}\n`);
        }
        continue;
      }
      if (line === '/startuplog' || line.startsWith('/startuplog ')) {
        // The sealed runtime serves /log from early boot — mid-`deploying` is
        // exactly when this log matters, so resolve the container URL now.
        if (!s.url) { try { await refreshSession(s); } catch { /* gate below reports */ } }
        if (!s.url) { out(`no container yet (${s.phase}) — nothing to read; /start or /reset creates one\n`); continue; }
        const n = Number(line.split(/\s+/)[1]) || 200;
        const res = await fetch(`${s.url}/log`, { signal: AbortSignal.timeout(10_000) });
        out(res.ok
          ? `${(await res.text()).split('\n').slice(-n).join('\n')}\n`
          : `container refused /log (HTTP ${res.status}) — agent is ${s.phase}; /agentlog has the runtime log once it's up\n`);
        continue;
      }
      if (line === '/settings subagents') {
        // The subagent models, picked again (and subagents on with them).
        const ag = await withWallet(ctx);
        const url = await ownerRouteUrl(ag, s);
        const { settings: cur } = await ag.agent.getSettings(s.sealId);
        const others: Record<string, unknown> = { ...((cur?.others && typeof cur.others === 'object' && !Array.isArray(cur.others)) ? cur.others as Record<string, unknown> : {}), subagents: true };
        let picked: SubagentModel[] | null | undefined;
        try {
          picked = await chooseSubagentModels(ag, s.sealId, { ...(cur ?? {}), others }, ask, url);
        } catch (e) {
          if (isCancelled(e)) { out('cancelled — nothing written\n'); continue; }
          throw e;
        }
        if (picked === undefined) { out('/settings subagents picks in the framed view — elsewhere: /settings others=\'{"subagents":true,"subagentModels":[…]}\'\n'); continue; }
        if (picked === null) { out('cancelled — nothing written\n'); continue; }
        others.subagentModels = picked;
        // A default no longer offered goes (sealed would ignore it).
        const d = others.subagentDefault as { provider?: string; model?: string } | undefined;
        if (d && !(d.provider === (cur?.provider ?? '0g-compute') && d.model === cur?.model) && !picked.some((m) => m.provider === d.provider && m.model === d.model)) delete others.subagentDefault;
        await settingsOp(ag, s.sealId, [`others=${JSON.stringify(others)}`], url, s.framework, ask);
        continue;
      }
      if (line === '/settings' || line.startsWith('/settings ')) {
        // The owner's configuration document: which model this agent thinks
        // with, and how hard. Bare shows it; key=value writes it (merged).
        // Owner-signed in both directions, so it needs the wallet client and
        // not the session's (possibly keyless) one.
        const ag = await withWallet(ctx);
        const words = tokenize(line).slice(1);
        const writes = words.filter((w) => /^[a-z_]+=/.test(w));
        if (writes.length && s.phase === 'running' && !(await confirmImpact([`write ${writes.map((w) => w.split('=')[0]).join(', ')} to agent ${s.agentId}'s settings (owner-signed): its runtime restarts to take them — ${runningText(await workRunning()).replace(' stop with it', ' are interrupted (tasks go on after it)')}`]))) { out('settings not written\n'); continue; }
        const written = await settingsOp(ag, s.sealId, words, await ownerRouteUrl(ag, s), s.framework, ask);
        // A saved level replaces a level /think set for this session: the
        // session's messages follow what was just saved.
        if (written && tokenize(line).slice(1).some((a) => a.startsWith('thinking='))) s.thinking = (written.thinking as ThinkingLevel | undefined) ?? undefined;
        continue;
      }
      if (line === '/cred' || line.startsWith('/cred ')) {
        const args = tokenize(line).slice(1);
        const ag = await withWallet(ctx);
        const url = await ownerRouteUrl(ag, s);
        await credInShell(irq, args, (io) => credOp(ag, s.sealId, args, { ...credIO(ask), ...io }, url));
        continue;
      }
      if (line === '/think' || line.startsWith('/think ')) {
        // cli/think.ts: per message where the runtime takes it, else the saved level.
        let ag: Awaited<ReturnType<typeof withWallet>> | undefined;
        const wallet = async () => (ag ??= await withWallet(ctx));
        await thinkCommand(tokenize(line)[1], {
          perMessage: s.phase === 'running' && (await s.client?.features?.({ refresh: true }).catch(() => null))?.turn_effort === true,
          session: s,
          // LEGACY(framework-migration): for the prime-agent note.
          framework: s.framework,
          readSaved: async () => (await (await wallet()).agent.getSettings(s.sealId)).settings?.thinking as string | undefined,
          writeSaved: async (level) => { const w = await wallet(); return (await settingsOp(w, s.sealId, [`thinking=${level}`], await ownerRouteUrl(w, s)))?.thinking as string | undefined; },
          out,
        });
        continue;
      }
      if (line === '/sessions' || line.startsWith('/sessions ')) {
        if (!s.client?.sessions) {
          out(s.phase !== 'running'
            ? `agent is ${s.phase} — /start or /reset to connect\n`
            // LEGACY(framework-migration): the framework test.
            : s.framework === '0g-harness' || s.framework === 'dsh'
              ? '(this runtime does not expose sessions — update the agent runtime)\n'
              : '(sessions are available on 0g-harness)\n');
          continue;
        }
        const { head, rest } = splitHead(line, 2);
        const sub = head[1] ?? '';
        // Titles are free text (Bob's notes is not shell quoting). Decode
        // an explicit outer quote while preserving ordinary title text.
        const quoted = /^(['"])[\s\S]*\1$/.test(rest);
        const arg = quoted ? tokenize(rest).join(' ') : rest.trim();
        // Under the Ink view, bare (or `switch` without one): the sessions in
        // a drawer, the one chat goes to chosen; Enter switches to the row.
        // Not during a turn (its output goes under the reply): the list then.
        if (activeInk && !outRedirect && !sub && s.client.listTasks) { await openWorkList(); continue; }
        if (activeInk && !outRedirect && (!sub || (sub === 'switch' && !arg))) {
          const list = await sessionRows(s.client);
          sessionsSeen = list;
          sessionsShown = shownSessions(list);
          const rows = orderSessions(list);
          const here = s.sessionId ?? 'owner-chat';
          const now = Date.now();
          const i = await choiceDrawer(activeInk, {
            title: 'sessions',
            hint: '↑↓ · Enter switches · Esc',
            rows: rows.map((x) => ({
              label: x.id === 'owner-chat' ? MAIN_SESSION : sessionTitle(x),
              detail: [x.updated_at ? agoText(x.updated_at > 1e12 ? x.updated_at : x.updated_at * 1000, now) : '', x.id === here ? 'here' : ''].filter(Boolean).join(' · '),
            })),
            start: Math.max(0, rows.findIndex((x) => x.id === here)),
            empty: 'no sessions — /sessions new [title] opens one',
          });
          if (i === null) continue;
          const hit = rows[i];
          if (hit.id === here) continue;
          await enterSession(hit);
          continue;
        }
        if (!sub || sub === 'list') {
          const list = await sessionRows(s.client);
          sessionsSeen = list;
          sessionsShown = shownSessions(list);
          for (const l of renderSessionList(list, s.sessionId ?? 'owner-chat', Date.now(), wrapWidth())) out(`${l}\n`);
          out('/sessions switch <#|id|title> · new [title] · fork [id] · main\n');
          continue;
        }
        if (sub === 'new' || sub === 'fork') {
          await leaveTask();
          const src = sub === 'fork' ? (arg || s.sessionId || 'owner-chat') : undefined;
          const made = await s.client.createSession!({ ...(sub === 'new' && arg ? { title: arg } : {}), ...(src ? { fork: src } : {}) });
          s.sessionId = made.id; s.sessionTitle = made.title || (src ? `fork of ${src === 'owner-chat' ? MAIN_SESSION : shortSessionId(src)}` : '');
          // A new screen with it (a fork's copied conversation on it).
          activeInk?.setPlan(null);
          await sessionScreen(s, src
            ? `(a copy of ${src === 'owner-chat' ? MAIN_SESSION : 'that session'}: chat now goes here)`
            : made.title ? '(a new session: chat now goes here)' : '(a new session: chat now goes here; the agent titles it after your first message)');
          continue;
        }
        // `main` (`default` before it) is the owner's default session, owner-chat.
        const toMain = sub === 'main' || sub === 'default' || (sub === 'switch' && (arg === 'main' || arg === 'default'));
        if (toMain) { void leaveTask(); s.sessionId = undefined; s.sessionTitle = undefined; activeInk?.setPlan(null); await sessionScreen(s); continue; }
        if (sub === 'switch' && isTaskSession(arg) && /^task-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(arg)) {
          if (arg !== s.sessionId) await enterSession({ id: arg, title: '' });
          continue;
        }
        if (sub === 'switch') {
          if (!arg) { out('usage: /sessions switch <#|id|title>\n'); continue; }
          const list = await sessionRows(s.client);
          sessionsSeen = list;
          // `main` names the owner's default session (owner-chat) wherever it is in the list.
          const picked: ReturnType<typeof pickSession> = !quoted && arg.toLowerCase() === MAIN_SESSION
            ? { hit: list.find((x) => x.id === 'owner-chat') ?? { id: 'owner-chat', title: '' } as AgentSession }
            : pickSession(list, arg, sessionsShown, quoted);
          let hit = picked.hit;
          if (picked.gone) { out(`#${picked.number} in the list you saw (${cleanCell(picked.gone.title)}) is gone — /sessions lists them again\n`); continue; }
          if (!hit && picked.number !== undefined && !sessionsShown) {
            // No list shown in this CLI yet: show it, and ask about that number in it.
            sessionsShown = shownSessions(list);
            for (const l of renderSessionList(list, s.sessionId ?? 'owner-chat', Date.now(), wrapWidth())) out(`${l}\n`);
            const row = sessionsShown[picked.number - 1];
            if (!row) { out(`there is no #${picked.number} — /sessions switch <#> with a number above\n`); continue; }
            const yes = await askYesNo(ask, `switch to #${picked.number}, ${row.title}? [Y/n] `, true);
            if (!yes) continue;
            hit = list.find((x) => x.id === row.id);
          }
          if (!hit) { out(picked.number !== undefined ? `there is no #${picked.number} in the list you saw — /sessions lists them\n` : `no session matches ${cleanCell(arg)}\n`); continue; }
          await enterSession(hit);
          continue;
        }
        out('usage: /sessions [list | switch <#|id|title> | new [title] | fork [id] | main]\n');
        continue;
      }
      if (line === '/answer' || line.startsWith('/answer ')) {
        const c = s.client;
        if (!c?.getTask || !c.taskInput) { out('(this agent has no tasks to answer: its framework has none — 0g-harness does)\n'); continue; }
        const arg = line.slice('/answer'.length).trim().split(/\s+/)[0] ?? '';
        const pickId = (): string | undefined => {
          const ids = [...new Set([...work.waiting().map((w) => w.task), ...tasksSeen])];
          if (!arg) return work.waiting()[0]?.task;
          const hits = ids.filter((x) => x === arg || x.startsWith(arg) || x.startsWith(`task-${arg}`));
          return hits.length === 1 ? hits[0] : undefined;
        };
        let id = pickId();
        if (!id && c.listTasks) {
          for (const t of await c.listTasks({ limit: 100 }).catch(() => [] as HarnessTask[])) work.saw(t);
          id = pickId();
        }
        if (!id) { out(arg ? `no task ${cleanCell(arg)} waits for your answer — /tasks lists them\n` : 'nothing waits for your answer\n'); continue; }
        if (!arg && work.waiting().length > 1) out(`(${work.waiting().length} wait for you: the oldest first)\n`);
        const answered = await answerFlow(id);
        if (answered && s.sessionId === id) {
          const shown = new Set<number>((await c.getTask(id).catch(() => null))?.records?.map((x) => x.id) ?? []);
          await followTaskView(id, shown);
        } else if (answered) out(`(the task goes on — /sessions switch to watch it)\n`);
        continue;
      }
      if ((line === '/tasks' || line.startsWith('/tasks ')) && s.client?.createTask) {
        // zgh-style tasks (0g-harness): pieces of work with their own
        // session, workspace and outcome records.
        const c = s.client;
        const rest = line.slice('/tasks'.length).trim();
        if (!rest && activeInk && !outRedirect && c.sessions) { await openWorkList(); continue; }
        const [sub = 'list', ...words] = rest.split(/\s+/).filter(Boolean);
        const after = (n: number): string => textAfterWords(rest, n);
        const withAttachments = async (text: string): Promise<{ text: string; images: ChatImage[] } | null> => {
          let body = text;
          const dropped = c.uploadFile ? findDroppedFiles(text) : [];
          if (dropped.some((p) => typeof p !== 'string')) {
            const r = stageDropped(dropped, (s.attached ??= []), (one) => out(`attached ${cleanCell(one.name)} (${one.image ? 'image' : 'file'})\n`));
            if ('refused' in r) { out(`not sent: ${cleanCell(r.refused)}\n`); return null; }
            body = r.text;
          }
          if (!s.attached?.length) return { text: body, images: [] };
          try {
            return await prepareAttachments(s.attached, body, c, (a) => out(`uploaded ${cleanCell(a.name)}\n`));
          } catch (e) {
            out(`not sent: ${cleanCell((e as Error).message)} — the attachments stay staged (/attach lists them)\n`);
            return null;
          }
        };
        const savedNote = (saved?: string[]): void => {
          if (saved?.length) out(`(the agent's model cannot view images: ${saved.length === 1 ? 'the image went' : `${saved.length} images went`} to it as ${saved.length === 1 ? 'a file' : 'files'})\n`);
        };
        // An id, or a unique start of one (with or without `task-`).
        const resolve = async (arg: string | undefined): Promise<string | null> => {
          if (!arg) { out('which task? give its id (/tasks lists them)\n'); return null; }
          if (/^session-[a-z0-9][a-z0-9-]{0,90}$/.test(arg)) return arg;
          // The full id, or a unique start of one (`task-` may be left out).
          const list = await c.listTasks!({ limit: 500 }).catch(() => null);
          if (!list) return arg; // the list could not be read: the id as given
          if (list.some((t) => t.id === arg)) return arg;
          const hits = list.filter((t) => t.id.startsWith(arg) || t.id.startsWith(`task-${arg}`));
          if (hits.length === 1) return hits[0].id;
          out(hits.length ? `${hits.length} tasks start with ${cleanCell(arg)} — give more of the id\n` : `no task ${cleanCell(arg)} — /tasks lists them\n`);
          return null;
        };
        if (sub === 'list' || sub === 'all') {
          const all = await c.listTasks!({ limit: 50 });
          tasksSeen = all.map((t) => t.id);
          const list = all.filter((t) => sub === 'all' || t.state !== 'archived');
          if (!list.length) { out('no tasks yet — /tasks new <what to do>\n'); continue; }
          for (const l of renderTaskTable(list, Date.now(), (process.stdout.columns || 80) - 1)) out(`${l}\n`);
          out('/tasks show <id> · input <id> [next] <text> · cancel <id> · archive <id>\n');
          continue;
        }
        if (sub === 'new') {
          const { title, prompt } = titledPrompt(after(1));
          if (!prompt) { out('usage: /tasks new [--title "<name>"] <what to do>\n'); continue; }
          const sent = await withAttachments(prompt);
          if (!sent) continue;
          let made: Awaited<ReturnType<NonNullable<typeof c.createTask>>>;
          try {
            made = await c.createTask!({ prompt: sent.text, ...(title ? { title } : {}), ...(sent.images.length ? { images: sent.images } : {}) });
          } catch (e) {
            out(`not sent: ${cleanCell(plainError(e))}${s.attached?.length ? ' — the attachments stay staged (/attach lists them)' : ''}\n`);
            continue;
          }
          s.attached = [];
          tasksSeen = [made.task.id, ...tasksSeen.filter((x) => x !== made.task.id)];
          const short = shortIds([cleanCell(made.task.id)])[0];
          savedNote(made.imagesSavedAsFiles);
          if (process.stdin.isTTY && !outRedirect && isTaskSession(made.task.id)) {
            out(`task ${short} — ${cleanCell(made.task.state)}: you are in it now (Esc stops its run, /sessions main switches back)\n`);
            await enterSession({ id: made.task.id, title: made.task.title ?? title ?? '' });
            continue;
          }
          out(`task ${short} — ${cleanCell(made.task.state)} (/tasks show ${short})\n`);
          continue;
        }
        if (sub === 'show') {
          const id = await resolve(words[0]);
          if (!id) continue;
          for (const l of renderTask(await c.getTask!(id))) out(`${l}\n`);
          continue;
        }
        if (sub === 'input') {
          const id = await resolve(words[0]);
          if (!id) continue;
          const next = words[1] === 'next';
          const text = after(next ? 3 : 2);
          if (!text) { out('usage: /tasks input <id> [next] <text>\n'); continue; }
          const sent = await withAttachments(text);
          if (!sent) continue;
          let r: Awaited<ReturnType<NonNullable<typeof c.taskInput>>>;
          try {
            r = await c.taskInput!(id, sent.text, { ...(next ? { mode: 'next' as const } : {}), ...(sent.images.length ? { images: sent.images } : {}) });
          } catch (e) {
            out(`not sent: ${cleanCell(plainError(e))}${s.attached?.length ? ' — the attachments stay staged (/attach lists them)' : ''}\n`);
            continue;
          }
          s.attached = [];
          const where = r.delivery === 'current-run' ? (r.steer ? 'read before its next model call' : 'its next turn')
            : r.delivery === 'next-run' ? 'waits for the next run (this one has reported)' : 'queued: it starts a run';
          out(`sent to ${cleanCell(id)} — ${where}\n`);
          savedNote(r.images_saved_as_files);
          continue;
        }
        if (sub === 'cancel' || sub === 'archive') {
          const id = await resolve(words[0]);
          if (!id) continue;
          if (sub === 'cancel') {
            const before = await c.getTask!(id);
            if (before.state !== 'working' && before.state !== 'queued') {
              out(`${cleanCell(id)} is not running (${cleanCell(before.state)})${before.state === 'needs-input' ? ': it waits for your answer — /answer answers it, /tasks archive puts it away' : ' — /tasks archive puts it away'}\n`);
              continue;
            }
            const t = await c.cancelTaskRun!(id);
            out(`${cleanCell(id)} — stopped (${cleanCell(t.state)}); /tasks archive puts it away\n`);
            continue;
          }
          if (!(await confirmImpact([`archive ${cleanCell(id)}: its run stops, its open questions close and reminders it set no longer reach it (what you write to it reopens it)`]))) { out('not archived\n'); continue; }
          const t = await c.archiveTask!(id);
          out(`${cleanCell(id)} — ${cleanCell(t.state)}\n`);
          continue;
        }
        out('usage: /tasks [list | all | new [--title "<name>"] <prompt> | show <id> | input <id> [next] <text> | cancel <id> | archive <id>]\n');
        continue;
      }
      if (line === '/proposals' || line.startsWith('/proposals ')) {
        const c = s.client;
        if (!c?.listProposals) {
          out(s.phase !== 'running' ? `agent is ${s.phase} — /start or /reset to connect\n` : '(this agent has no skill proposals — update the agent runtime)\n');
          continue;
        }
        const [sub = 'list', ...words] = line.slice('/proposals'.length).trim().split(/\s+/).filter(Boolean);
        const listOrNone = async (): Promise<Awaited<ReturnType<NonNullable<typeof c.listProposals>>> | null> => {
          try { return await c.listProposals!(); } catch (e) {
            if (!/HTTP 404\b/.test((e as Error)?.message ?? '')) throw e;
            out('(this agent\'s runtime has no skill proposals — it is older than them, or hosts no services; nothing changed)\n');
            return null;
          }
        };
        const resolve = async (arg: string | undefined): Promise<string | null> => {
          if (!arg) { out('which proposal? give its id (/proposals lists them)\n'); return null; }
          const { proposals } = await c.listProposals!();
          const hits = proposals.filter((x) => x.id === arg || x.id.startsWith(arg) || x.id.startsWith(`p-${arg}`));
          if (hits.length === 1) return hits[0].id;
          out(hits.length ? `${hits.length} proposals start with ${cleanCell(arg)} — give more of the id\n` : `no proposal ${cleanCell(arg)} — /proposals lists them\n`);
          return null;
        };
        if (sub === 'list') {
          const listed = await listOrNone();
          if (!listed) continue;
          const { proposals, autoApply, staged } = listed;
          proposalsSeen = proposals.map((x) => x.id);
          if (!proposals.length) out(`no skill proposals yet — the agent drafts one from its hired work (${staged} job report(s) wait)\n`);
          else for (const l of renderProposalTable(proposals, Date.now())) out(`${l}\n`);
          out(`automatic application is ${autoApply ? 'on' : 'off'} · /proposals show <id> · approve <id …> · reject <id> · revert <id> · auto on|off\n`);
          continue;
        }
        if (sub === 'show') {
          const id = await resolve(words[0]);
          if (!id) continue;
          for (const l of renderProposal(await c.getProposal!(id))) out(`${l}\n`);
          continue;
        }
        if (sub === 'approve') {
          if (!words.length) { out('usage: /proposals approve <id …>\n'); continue; }
          const ids: string[] = [];
          for (const w of words) { const id = await resolve(w); if (!id) { ids.length = 0; break; } ids.push(id); }
          if (!ids.length) continue;
          const done = await c.approveProposals!(ids);
          for (const p of done) out(`applied ${cleanCell(p.id)}: ${p.skills.map((x) => `${cleanCell(x.name)} ${x.change}`).join(', ')} — committed on chain within a minute; /proposals revert ${cleanCell(p.id)} puts it back\n`);
          continue;
        }
        if (sub === 'reject' || sub === 'revert') {
          const id = await resolve(words[0]);
          if (!id) continue;
          const p = sub === 'reject' ? await c.rejectProposal!(id) : await c.revertProposal!(id);
          out(`${cleanCell(p.id)} — ${cleanCell(p.state)}${sub === 'revert' ? ' (the skills it changed are back)' : ''}\n`);
          continue;
        }
        if (sub === 'auto' && (words[0] === 'on' || words[0] === 'off')) {
          if (!(await listOrNone())) continue;
          const ag = await withWallet(ctx);
          const url = await ownerRouteUrl(ag, s);
          const { settings: cur, version } = await ag.agent.getSettings(s.sealId);
          const others: Record<string, unknown> = { ...((cur?.others && typeof cur.others === 'object' && !Array.isArray(cur.others)) ? cur.others as Record<string, unknown> : {}) };
          if (words[0] === 'on') others.skillProposalsAutoApply = true;
          else delete others.skillProposalsAutoApply;
          const after = await settingsOp(ag, s.sealId, [`others=${JSON.stringify(others)}`], url, s.framework, ask, undefined, version);
          const now = (after?.others as Record<string, unknown> | undefined)?.skillProposalsAutoApply === true;
          if (now !== (words[0] === 'on')) continue;
          out(words[0] === 'on'
            ? 'automatic application on: a proposal applies once its checks pass, and its task\'s report names /proposals revert <id>; one that changes plugin code still waits for your review\n'
            : 'automatic application off: every proposal waits for your review\n');
          continue;
        }
        out('usage: /proposals [list | show <id> | approve <id …> | reject <id> | revert <id> | auto on|off]\n');
        continue;
      }
      if (line === '/activities' || line === '/tasks') {
        // An agent with an activity list (0g-harness) answers for everything
        // that runs on it: every turn, yours and the ones it opened itself,
        // and every background command and subagent, with who did each.
        if (s.client?.activities) {
          const list = await s.client.activities({ limit: 30 });
          if (!list.length) { out('nothing has run on this agent yet\n'); continue; }
          for (const l of renderActivityTable(list, Date.now(), (process.stdout.columns || 80) - 1)) out(`${l}\n`);
          out('/result <id> shows one · /cancel <id> stops one (an id as listed) · /cancel all stops everything running\n');
          continue;
        }
        if (line === '/activities') { out('(this agent has no activity list — /tasks shows this session\'s long tasks)\n'); continue; }
        // Long-task surface (responses transport). The list is this session's
        // memory of submitted ids; status is fetched live from the agent.
        if (!s.client?.task) { out('(this agent has no task surface — chat turns are connection-bound here)\n'); continue; }
        if (!s.tasks?.length) { out('no tasks started from this session yet — every chat turn on this agent is one; /result <id> also re-attaches by id\n'); continue; }
        let displacedFromTasks: string | null = null;
        const rows = await Promise.all(s.tasks.map(async (t) => {
          const snap = await s.client!.task!(t.id).catch((e: Error) => {
            // DEFENSIVE: task() is an ungated GET today (the seat gates only
            // POST /v1/*), so this leg cannot fire on current images — but if
            // the gate ever widens, a 409 displaced is a seat event and routes
            // to the same prompt instead of "unknown (evicted…)".
            if (displacedFailure(e.message ?? '')) displacedFromTasks = e.message;
            return null;
          });
          return { ...t, status: snap?.status ?? 'unknown (evicted or agent restarted)' };
        }));
        if (displacedFromTasks && (await displacedSeat(displacedFromTasks, 'retry /tasks')) !== null) continue;
        for (const t of rows.reverse()) {
          out(`  ${cleanCell(t.id)}  ${cleanCell(t.status).padEnd(12)} ${Math.round((Date.now() - t.at) / 1000)}s ago  ${cleanCell(t.prompt)}\n`);
        }
        out('re-attach with /result [id] (default: latest)\n');
        continue;
      }
      if (line === '/steps' || line.startsWith('/steps ') || line === '/output' || line.startsWith('/output ')) {
        // cli/steps.ts: a turn's or a task's steps, a command's output.
        await stepsCommand(line, {
          client: s.client,
          latestTurn: [...(s.tasks ?? [])].reverse().find((t) => t.session === s.sessionId)?.id,
          shortId: (id) => shortIds([id])[0],
          errorText: plainError,
          out,
        });
        continue;
      }
      if (line === '/result' || line.startsWith('/result ')) {
        // A background command or a subagent is not a turn: its record is
        // the activity list's, and it has no stream to follow.
        let named = commandId(line);
        // An id, or a unique start of one, from the agent's activity list.
        if (named && s.client?.activity && s.client.activities) {
          const known = await s.client.activity(named).then(() => true, () => false);
          if (!known) {
            const hits = (await s.client.activities({ limit: 500 }).catch(() => [])).filter((a) => a.id.startsWith(named!));
            if (hits.length !== 1) {
              out(hits.length ? `${hits.length} start with ${cleanCell(named)} — give more of the id\n` : `no match in the latest 500 activities for ${cleanCell(named)} — use the full id for an older activity\n`);
              continue;
            }
            named = hits[0].id;
          }
        }
        if (named && s.client?.activity) {
          const t = await s.client.activity(named).catch(() => null);
          if (t && t.type !== 'turn') {
            out(`${shortIds([cleanCell(t.id)])[0]} — ${cleanCell(t.status)} · by ${cleanCell(t.actor)} · ${cleanCell(t.label)}\n`);
            if (t.output_text) out(`${cleanStream(t.output_text)}\n`);
            else if (t.type === 'command') out((await s.client.features?.({ refresh: true }).catch(() => null))?.steps === true ? `(its output: /output ${shortIds([cleanCell(t.id)])[0]})\n` : '(a command\'s output goes to the agent, which reports on it in a notice when the command finishes — /inbox)\n');
            if (t.error) out(`error: ${cleanCell(t.error)}\n`);
            continue;
          }
        }
        if (!s.client?.task || !s.client.followTask) { out('(this agent has no task surface)\n'); continue; }
        // Bare: the newest turn of the session chat goes to now.
        const id = named ?? [...(s.tasks ?? [])].reverse().find((t) => t.session === s.sessionId)?.id;
        if (!id) { out('no task to show — /result <id>, or start one by chatting\n'); continue; }
        // Adopt an explicitly-named id into this session's task memory: the
        // id may come from another window, a /tasks listing before a restart,
        // or a dropped-connection message — once /result shows it, /cancel
        // (bare form) can stop it without re-typing the id.
        if (named && !s.tasks?.some((t) => t.id === id)) {
          (s.tasks ??= []).push({ id, prompt: '(adopted by /result)', at: Date.now() });
        }
        const snap = await s.client.task(id).catch(async (e: Error) => {
          // DEFENSIVE: ungated GET (see /tasks) — routed in case the gate widens
          if ((await displacedSeat(e.message ?? '', `retry /result ${id}`)) !== null) return null;
          out(`(${cleanCell(plainError(e))})\n`);
          return null;
        });
        if (!snap) continue;
        if (snap.status === 'completed' || snap.status === 'cancelled' || snap.status === 'failed') {
          out(`task ${shortIds([cleanCell(id)])[0]} — ${cleanCell(snap.status)}\n`);
          if (snap.output_text) out(`${cleanStream(snap.output_text)}\n`);
          if (snap.error) out(`error: ${cleanCell(snap.error.message)}\n`);
          continue;
        }
        // Still running: re-attach live. Text so far arrives via the replay
        // (followTask starts at sequence 0), so don't pre-print the snapshot.
        // Esc here stops WATCHING only (the deliberate stop stays on the chat
        // turn's Esc / the task's cancel).
        const shortId = shortIds([cleanCell(id)])[0];
        out(`task ${shortId} — ${cleanCell(snap.status)}; following (Esc stops watching, not the task; then /cancel ${shortId} stops it)\n`);
        const ac = new AbortController();
        irq.streaming = ac;
        // What the owner enters meanwhile goes into it, as into any running
        // owner turn; what it does not read is answered after, and followed.
        const after: FollowUp[] = [];
        let steering: Steering | null = null;
        const view = openTurn(s, () => steering?.texts ?? [], !!(s.client.steer && process.stdin.isTTY), () => steering?.next ?? []);
        steering = makeSteering(view, after);
        if (process.stdin.isTTY) { (ask as Ask).whileBusy?.(busyEntries(view, steering)); (ask as Ask).held = steering?.held ?? null; }
        // The agent's text: under the Ink view drawn as a reply (`⏺`), else after `agent> `.
        const say = sayer(view);
        let stopped = false;
        try {
          const onActivity = (label: string, detail?: AgentActivityDetail): void => {
            if (label === 'steer received') readNote(view, steering?.read());
            else { view.activity?.(label, detail); onBrowserHandoff(detail, s.url, (t) => view.note(t), undefined, undefined, { turn: id, full: fullResults(s.client, id) }); }
          };
          for await (const delta of s.client.followTask(id, { signal: ac.signal, onActivity })) say(delta);
          view.end();
          out('\n');
        } catch (e) {
          view.end();
          stopped = ac.signal.aborted;
          out(stopped
            ? `\n(stopped watching — the task continues; /result re-attaches, then /cancel ${shortIds([cleanCell(id)])[0]} stops it)\n`
            : `\n(${(e as Error).message})\n`);
        } finally {
          view.end();
          irq.streaming = null;
          (ask as Ask).whileBusy?.(null); (ask as Ask).held = null;
        }
        if (!stopped) await steering?.settle(after);
        await followUps(after);
        continue;
      }
      if (line === '/cancel' || line.startsWith('/cancel ')) {
        if (!s.client) { out(`agent is ${s.phase} — /start or /reset to connect; /cancel needs a live connection (a task to cancel, if any, keeps running server-side)\n`); continue; }
        // The re-attach gap: Esc only cancels a turn THIS connection started
        // (s.currentTask); after a dropped stream the id is gone while the
        // turn keeps running server-side (on the responses transport that
        // survival is the feature). /cancel is the explicit brake: by id, or
        // everything in flight this session knows.
        let id = commandId(line);
        if (id && id !== 'all' && s.client.cancelTaskRun && s.client.getTask && /^task-/.test(id)) {
          const full = tasksSeen.find((x) => x === id || x.startsWith(id!)) ?? id;
          try {
            const before = await s.client.getTask(full);
            if (before.state !== 'working' && before.state !== 'queued') {
              out(`${cleanCell(full)} is not running (${cleanCell(before.state)})${before.state === 'needs-input' ? ': it waits for your answer — /answer answers it, /tasks archive puts it away' : ' — /tasks archive puts it away'}\n`);
              continue;
            }
            const t = await s.client.cancelTaskRun(full);
            out(`⏹ ${cleanCell(full)} — stopped (${cleanCell(t.state)}); /tasks archive puts it away\n`);
          } catch (e) {
            out(`(cancel failed: ${cleanCell(plainError(e))})\n`);
          }
          continue;
        }
        // An agent with an activity list (0g-harness) stops any activity by id
        // (a turn, a background command, a subagent), and all of them at once.
        if (id && s.client.stopActivity && s.client.stopAllActivities) {
          for (;;) {
            try {
              // An id as /activities lists it: a unique start of one.
              if (id !== 'all' && s.client.activities) {
                const list = await s.client.activities({ limit: 500 }).catch(() => null);
                const hits = list?.filter((a) => a.id.startsWith(id!)) ?? [];
                if (list && !list.some((a) => a.id === id) && hits.length === 1) id = hits[0].id;
                else if (list && hits.length > 1 && !list.some((a) => a.id === id)) { out(`${hits.length} activities start with ${cleanCell(id)} — give more of the id\n`); break; }
              }
              const stopped = id === 'all' ? await s.client.stopAllActivities() : [await s.client.stopActivity(id)];
              if (!stopped.length) out('nothing running\n');
              for (const x of stopped) out(`⏹ ${cleanCell(x.id)} — ${STOP_OUTCOME[x.outcome] ?? x.outcome}\n`);
              break;
            } catch (e) {
              const d = await routeTaskFailure(out, displacedSeat, e, `(cancel failed: ${(e as Error).message})\n`, `retry /cancel ${id}`);
              if (d === 'reclaimed') continue; // seat is back — retry
              break;
            }
          }
          continue;
        }
        if (id === 'all') {
          out('(this agent has no task list: bare /cancel stops what this session started, /stop stops the whole container)\n');
          continue;
        }
        if (!id && s.client?.task) {
          if (!s.tasks?.length) { out(`no task id given and none started from this session — /cancel <id>, or ${s.client.activities ? '/activities' : '/tasks'} to list (after a CLI restart or /back+use, this session starts empty)\n`); continue; }
          // Fetch live statuses; a fetch FAILURE is not "not in flight" —
          // only a 404 means the record is gone. Anything else (network
          // error, 5xx, 401, 409) means we could not CHECK, and the honest
          // answer is to say so, not to claim nothing is running.
          const rows: Array<{ id: string; status: string }> = [];
          let displacedDuringCheck: string | null = null;
          const unreachable: string[] = [];
          for (const t of s.tasks) {
            try {
              const snap = await s.client!.task!(t.id);
              rows.push({ id: t.id, status: snap.status });
            } catch (e) {
              const msg = (e as Error).message ?? '';
              // DEFENSIVE: ungated GET (see /tasks) — routed in case the gate widens
              if (displacedFailure(msg)) { displacedDuringCheck = msg; break; }
              if (msg.includes('HTTP 404')) rows.push({ id: t.id, status: 'unknown' });
              else unreachable.push(t.id);
            }
          }
          if (displacedDuringCheck && (await displacedSeat(displacedDuringCheck, 'retry /cancel')) !== null) continue;
          if (unreachable.length) {
            out(`could not reach the agent to check: ${unreachable.join(', ')} — the tasks may still be running; retry /cancel, or /cancel <id> directly\n`);
            continue;
          }
          // A brake stops everything in flight, newest first — stopping only
          // the newest would leave an older running turn alive (0g-harness and
          // prime serialize turns, so a queued one is waiting on the running one).
          // LEGACY(framework-migration): the prime mention.
          const inFlight = inFlightIds(rows);
          if (!inFlight.length) { out(`nothing in flight from this session — ${s.client.activities ? '/activities' : '/tasks'} to list; a finished task cannot be cancelled\n`); continue; }
          if (s.client?.cancelTask) {
            let seatGone = false;
            for (const tid of inFlight) {
              // Retry the SAME id after a reclaim — the 409 killed this
              // cancel, not the task; every other in-flight id still needs
              // its own brake.
              for (;;) {
                try {
                  const t = await s.client.cancelTask(tid);
                  out(`⏹ cancel ${cleanCell(tid)} — ${t.status === 'completed' ? 'already finished' : cleanCell(t.status)}\n`);
                  break;
                } catch (e) {
                  const d = await routeTaskFailure(out, displacedSeat, e, `(cancel ${tid} failed: ${(e as Error).message})\n`, `retry /cancel ${tid}`);
                  if (d === 'reclaimed') continue; // seat is back — retry this id
                  if (d === 'left') { out(`(cancel ${tid} skipped — the seat is held by another client)\n`); seatGone = true; }
                  break;
                }
              }
              if (seatGone) break; // every further POST would 409 the same way
            }
            continue;
          }
        }
        if (id && s.client?.cancelTask) {
          for (;;) {
            try {
              const t = await s.client.cancelTask(id);
              out(`⏹ cancel ${cleanCell(id)} — ${t.status === 'completed' ? 'already finished' : cleanCell(t.status)}\n`);
              break;
            } catch (e) {
              const d = await routeTaskFailure(out, displacedSeat, e, `(cancel failed: ${(e as Error).message})\n`, `retry /cancel ${id}`);
              if (d === 'reclaimed') continue; // seat is back — retry
              break;
            }
          }
          continue;
        }
        if (id && !s.client?.cancelTask) {
          // An id was asked for but this image has no task-level cancel: do
          // NOT silently interrupt "whatever is running" instead — but on
          // 0g-harness and prime the agent-wide interrupt DOES stop the running turn,
          // so point there instead of claiming nothing can be done.
          // LEGACY(framework-migration): the prime mention.
          out(s.client?.interrupt
            ? '(this agent image has no per-task cancel — the bridge interrupt stops the current running turn; try /cancel with no id)\n'
            : '(this agent image has no task-level cancel — on agents without the task surface turns stop when the connection drops)\n');
          continue;
        }
        // Bare /cancel on an image without the task surface: same brake as
        // Esc at the idle prompt.
        if (!s.client?.interrupt) { out('(this agent image has no cancel path — /stop stops the whole container)\n'); continue; }
        const r = await s.client.interrupt().catch(async (e) => {
          // gated POST, same as the Esc brake
          if (await routeTaskFailure(out, displacedSeat, e, `(interrupt failed: ${(e as Error).message})\n`, 'retry the interrupt') !== 'raw') return null;
          return null;
        });
        if (r) out(r.aborted ? '⏹ stopped the running turn\n' : `(nothing was running${r.note && !/nothing|no task|not running/i.test(r.note) ? ` — ${cleanCell(r.note)}` : ''})\n`);
        continue;
      }
      if (line === '/inbox' || line === '/inbox all' || line === '/notices' || line === '/notices all') {
        if (!s.client) { out(`agent is ${s.phase} — /start or /reset first\n`); continue; }
        if (!s.client.inbox) { out('(no notices on this agent: its framework does not run work in the background)\n'); continue; }
        const all = line.endsWith(' all');
        const page = await s.client.inbox(all ? { after: 0 } : {});
        if (!page.data.length) { out(noNoticesText(all)); continue; }
        out(page.data.map(renderInboxMessage).join('\n'));
        const through = Math.max(...page.data.map((m) => m.seq));
        if (through > page.read_through) await s.client.ackInbox?.(through).catch(() => undefined);
        continue;
      }
      if (line === '/schedules') {
        if (!s.client) { out(`agent is ${s.phase} — /start or /reset first\n`); continue; }
        if (!s.client.schedules) { out('(no reminders on this agent: its framework does not support them)\n'); continue; }
        const r = await s.client.schedules();
        if (!r.enabled) { out('reminders are off on this agent (the "schedule" switch in /settings others)\n'); continue; }
        if (!r.data.length) { out('no reminders set — the agent sets one when you ask it to remind you of something\n'); continue; }
        for (const l of renderSchedules(r.data, Date.now())) out(`${l}\n`);
        out('to remove one, ask the agent to\n');
        continue;
      }
      if (line === '/attach' || line.startsWith('/attach ')) {
        if (!s.client) { out(`agent is ${s.phase} — /start or /reset first\n`); continue; }
        if (!s.client.uploadFile) { out('(this agent takes no files or images: its framework has no upload route — 0g-harness does)\n'); continue; }
        const staged = (s.attached ??= []);
        const args = tokenize(line.slice('/attach'.length).trim());
        if (!args.length) {
          out(staged.length ? `attached to your next message or task (/tasks new, /tasks input):\n${describeStaged(staged).map(cleanCell).join('\n')}\n(/attach clear drops them)\n` : 'nothing attached — /attach <path …> adds files or images to your next message or task\n');
          continue;
        }
        if (args.length === 1 && args[0] === 'clear') { staged.length = 0; out('attachments dropped\n'); continue; }
        for (const a of args) {
          try {
            const one = stageFile(a, staged);
            staged.push(one);
            out(`attached ${cleanCell(one.name)} (${one.image ? 'image, goes with the message' : 'file, uploaded when you send'})\n`);
          } catch (err) {
            out(`not attached: ${cleanCell((err as Error).message)}\n`);
          }
        }
        if (staged.length) out('your next message or task carries them\n');
        continue;
      }
      if (line === '/files auto' || line.startsWith('/files auto ')) {
        // Whether new files from the agent are saved by themselves: this
        // CLI's setting (config.json filesAuto), for every agent.
        const to = line.slice('/files auto'.length).trim();
        if (to && to !== 'on' && to !== 'off') { out('usage: /files auto [on|off]\n'); continue; }
        if (to) {
          filesAuto = to === 'on';
          saveConfig({ filesAuto: filesAuto ? 'on' : undefined });
        }
        const where = outbox ? tildePath(outbox.dir) : `~/agentdna/${cleanCell(s.agentId)}/outbox`;
        out(filesAuto
          ? `new files the agent leaves for you are saved to ${where} by themselves${terminal ? '' : ' (when the session runs on a terminal)'} — /files auto off stops that\n`
          : `new files the agent leaves for you are not saved by themselves: they are counted, ${activeInk ? 'Ctrl-O or /files opens them, Enter saves one to' : '/files lists them, /download <name> saves one to'} ${where} and takes it off the agent — /files auto on saves them by themselves\n`);
        if (to) checkOutbox();
        continue;
      }
      if (line === '/files' || line.startsWith('/files ') || line === '/download' || line.startsWith('/download ')) {
        if (!s.client) { out(`agent is ${s.phase} — /start or /reset first\n`); continue; }
        if (!s.client.listFiles || !s.client.downloadFile) { out('(this agent hands over no files: its framework has no files route — 0g-harness does)\n'); continue; }
        if (line === '/files' || line.startsWith('/files ')) {
          const which = line.slice('/files'.length).trim();
          if (which && which !== 'inbox' && which !== 'outbox') { out('usage: /files [inbox|auto [on|off]]\n'); continue; }
          const dir = which === 'inbox' ? 'inbox' : 'outbox';
          // Under the view the agent's files open in the drawer.
          if (dir === 'outbox' && activeInk && outbox) { await openFiles(); continue; }
          const files = await s.client.listFiles(dir);
          if (dir === 'outbox') {
            outboxNames = files.map((f) => f.name);
            // Listed: not new any more (when they are not saved by themselves).
            if (!filesAuto) outbox?.listed(files);
          }
          if (!files.length) {
            // Saved by themselves: they leave the agent's outbox for this folder.
            out(filesText(dir, true, dir === 'outbox' && outbox && filesAuto ? cleanCell(tildePath(outbox.dir)) : undefined, savedHere));
            continue;
          }
          out(filesText(dir, false));
          for (const l of renderFiles(files)) out(`${cleanCell(l)}\n`);
          out(`/download ${dir === 'inbox' ? 'inbox/' : ''}<name> saves one here${dir === 'outbox' ? ' and takes it off the agent' : ''}${dir === 'outbox' && outbox && filesAuto ? ` · new ones are saved to ${tildePath(outbox.dir)} by themselves` : ''}\n`);
          continue;
        }
        const args = tokenize(line.slice('/download'.length).trim());
        if (!args.length || args.length > 2) { out('usage: /download <name> [local path]\n'); continue; }
        const { dir, name } = parseDownloadName(args[0]);
        let bytes: Uint8Array;
        try {
          bytes = await s.client.downloadFile(dir, name);
        } catch (e) {
          if (!(e instanceof Error)) throw e;
          if (!/HTTP 404/.test(e.message)) throw e;
          const local = dir === 'outbox' ? outbox?.savedPath(name) : undefined;
          if (local) { out(`already saved to ${cleanCell(tildePath(local))}\n`); continue; }
          throw new CliError('UNKNOWN', `no file ${name} in the agent's ${dir === 'inbox' ? 'inbox' : 'outbox'} — /files${dir === 'inbox' ? ' inbox' : ''} lists them`);
        }
        const saved = saveDownload(bytes, name, args[1]);
        // A file the agent left for the owner: saved, it comes off the agent's
        // disk (only this revision: a newer one written since stays).
        let gone = '';
        if (dir === 'outbox' && s.client.acknowledgeFile) {
          const r = await s.client.acknowledgeFile(name, createHash('sha256').update(bytes).digest('hex')).catch(() => null);
          gone = r === 'deleted' ? ', taken off the agent' : r === 'changed' ? ' (the agent has a newer one, kept there)' : '';
        }
        out(`saved ${cleanCell(name)} (${bytes.length} bytes) → ${cleanCell(tildePath(saved))}${gone}\n`);
        continue;
      }
      if (line.startsWith('/')) {
        // A path (a file dragged in that is gone, a screenshot's temporary
        // copy): said so, not taken for a command.
        const first = line.split(/\s+/)[0];
        if (looksLikePath(first)) { out(`file not found: ${cleanCell(basename(first.replace(/\\(.)/g, '$1')))} — nothing sent\n`); continue; }
        // One line: the nearest command, and where the rest are.
        const near = didYouMean(first, L2_WORDS);
        out(`unknown command: ${cleanCell(first)}${near ? ` — did you mean \`${near}\`?` : ''} · \`/help\` lists the commands\n`);
        continue;
      }
    } catch (e) {
      // Show the remedy too: an error whose whole point is "do this instead"
      // (a refused settings write, a missing wallet) is useless without it.
      if (isCancelled(e)) { out('cancelled\n'); continue; }
      const p = explainError(e);
      out(`error: ${cleanCell(p.message)}${p.remedy ? `\n  → ${p.remedy}` : ''}\n`); continue;
    }
    } // commands
    chat = true;
    } while (false);
    return chat ? 'chat' : 'next';
  };
  // ── while a turn runs ──
  // A command that only reads runs at once, its output gathered and printed
  // above the prompt as one block, one command at a time.
  let readsNow: Promise<void> = Promise.resolve();
  const runNow = (line: string, view: TurnView): void => {
    readsNow = readsNow.then(async () => {
      let text = '';
      outRedirect = (t) => { text += t; };
      try {
        await runCommand(line, false);
      } catch (e) {
        text += `error: ${(e as Error).message}\n`;
      } finally {
        outRedirect = null;
      }
      // Under the Ink view: the command as the owner's line, its output under it (`⎿`).
      if (activeInk) {
        activeInk.owner(line);
        if (text) activeInk.print(cleanStream(text));
        return;
      }
      const block = `${line}\n${cleanStream(text)}`;
      if (atPrompt) printAbovePrompt(block);
      // Below what the reply has written so far: its line ends there.
      else if (view.after) view.after(block);
      else view.note(block);
    });
  };
  /**
   * What the owner enters while a turn runs (on a terminal). A command alone
   * on its line never goes to the agent: one that only reads runs now, any
   * other when the turn ends, and it says so. Other text goes into the turn
   * where the agent takes it (`steering`), else it waits for the next turn.
   */
  const taskBusy = (id: string) => (view: TurnView) => (e: Entry): boolean => {
    const t = e.text.trim();
    if (t && !commandEntry(e) && !findDroppedFiles(t).some((p) => typeof p !== 'string')) {
      if (!s.client?.taskInput) return true;
      activeInk?.owner(t);
      s.client.taskInput(id, t).then((r) => view.note(`(sent to the task — ${deliveryText(r)})`), (err) => view.note(`(not sent: ${cleanCell(plainError(err))})`));
      return true;
    }
    if (t && commandEntry(e) && (LEAVES_TASK_VIEW.test(t) || !readOnlyCommand(t))) {
      view.note(`(${t.split(/\s+/)[0]} runs now — the task carries on)`);
      leavingByCommand = true;
      irq.streaming?.abort();
      return false;
    }
    return busyEntries(view, null)(e);
  };
  const leaveTask = async (): Promise<void> => {
    const id = s.sessionId;
    const c = s.client;
    if (!isTaskSession(id) || !c?.getTask) return;
    try {
      const t = await c.getTask(id).catch(() => null);
      if (!t || t.state !== 'done' || t.put_away || (t.records ?? []).some(waitsOnOwner)) return;
      if (c.putAwayTask) await c.putAwayTask(id).catch(async (e) => { if (/HTTP 404/.test(String((e as Error)?.message)) && c.archiveTask) await c.archiveTask(id); else throw e; });
      else if (c.archiveTask) await c.archiveTask(id);
      else return;
      out(`(${cleanCell(t.title)} is done and put away — ${activeInk ? '/tasks' : '/tasks all'} lists it; what you write to it reopens it)\n`);
    } catch { /* left as it was */ }
  };
  const confirmImpact = async (lines: readonly string[]): Promise<boolean> => {
    for (const l of lines) out(`${l}\n`);
    if (!process.stdin.isTTY || outRedirect) return true;
    try { return /^y(es)?$/i.test((await ask('go ahead? (y/N) ')).trim()); } catch { return false; }
  };
  const workRunning = async (): Promise<{ tasks: number; turns: number }> => {
    const c = s.client;
    if (!c) return { tasks: 0, turns: 0 };
    const tasks = c.listTasks ? (await c.listTasks({ limit: 100 }).catch(() => [] as HarnessTask[])).filter((t) => t.state === 'working' || t.state === 'queued').length : 0;
    const turns = c.activities ? (await c.activities({ status: 'in_progress', limit: 50 }).catch(() => [] as AgentActivityInfo[])).filter((a) => a.type === 'turn' && !isTaskSession(a.session)).length : 0;
    return { tasks, turns };
  };
  const runningText = (w: { tasks: number; turns: number }): string => {
    const parts = [w.tasks ? `${w.tasks} task${w.tasks === 1 ? '' : 's'}` : '', w.turns ? `${w.turns} session turn${w.turns === 1 ? '' : 's'}` : ''].filter(Boolean);
    return parts.length ? `${parts.join(' and ')} running now stop with it` : 'nothing is running now';
  };
  const offerCredentials = async (): Promise<void> => {
    if (!s.client || !s.url) return;
    const ac = new AbortController();
    irq.streaming = ac;
    try {
      const ag = await withWallet(ctx);
      const tell = await answerPending(ag, s.sealId, { ...credIO(ask), ask: (ask as Ask).fresh ?? ask }, {
        agentUrl: await ownerRouteUrl(ag, s), later: credLater, tokenize, signal: ac.signal,
        askedBy: (id) => {
          const from = credFrom.get(id);
          if (!from || from === (s.sessionId ?? 'owner-chat')) return undefined;
          return isTaskSession(from) ? `task ${taskTitles.get(from) || shortIds([cleanCell(from)])[0]}` : `session ${from === 'owner-chat' ? MAIN_SESSION : from}`;
        },
        route: (id, text) => {
          const from = credFrom.get(id);
          if (!from || !isTaskSession(from) || from === s.sessionId || !s.client?.taskInput) return false;
          void s.client.taskInput(from, text).catch(() => undefined);
          return true;
        },
      });
      if (tell.length && isTaskSession(s.sessionId) && s.client?.taskInput) await s.client.taskInput(s.sessionId, tell.join('\n')).catch(() => undefined);
      else if (tell.length) queued.push(tell.join('\n'));
    } catch (e) {
      if (!(e instanceof CliError && e.code === 'WALLET_REQUIRED')) {
        out(`\n(credential requests: ${cleanCell(e instanceof Error ? e.message : String(e))})\n`);
      }
    } finally {
      irq.streaming = null;
    }
  };
  let leavingByCommand = false;
  let resumeAfter: string | null = null;
  const stopTaskRun = async (id: string): Promise<void> => {
    const c = s.client;
    if (!c?.cancelTaskRun || !c.getTask) { out('\n(this agent cannot stop a task\'s run — the task carries on)\n'); return; }
    try {
      const t = await c.getTask(id);
      if (t.state !== 'working' && t.state !== 'queued') {
        out(t.state === 'needs-input' ? '\n(the task waits for your answer — /answer)\n' : `\n(the task is ${cleanCell(t.state)} — nothing to stop)\n`);
        return;
      }
      const r = (await c.cancelTaskRun(id)) as HarnessTask & { cancel?: string };
      out(r.cancel === 'pending'
        ? '\n⏹ stopping the task\'s run — it ends after the step in flight; what you type next starts it again\n'
        : '\n⏹ interrupted — the task\'s run stopped; what you type next starts it again\n');
    } catch (e) {
      out(`\n(the run could not be stopped: ${cleanCell(plainError(e))} — the task carries on)\n`);
    }
  };
  const notYet = (): false => { out('(not answered yet — /answer when you are ready)\n'); return false; };
  const answerFlow = async (id: string, o: { record?: number; printed?: boolean } = {}): Promise<boolean> => {
    const c = s.client;
    if (!c?.getTask || !c.taskInput) { out('(this agent takes no task answers: its framework has no tasks — 0g-harness does)\n'); return false; }
    let t: HarnessTask;
    try { t = await c.getTask(id); } catch (e) { out(`(the task could not be read: ${cleanCell(plainError(e))})\n`); return false; }
    work.saw(t);
    const open = (t.records ?? []).filter(waitsOnOwner);
    const r = (o.record !== undefined ? open.find((x) => x.id === o.record) : undefined) ?? open[0];
    const name = cleanCell(t.title) || `task ${shortIds([cleanCell(id)])[0]}`;
    if (!r) { out(`(${name} waits on nothing from you now)\n`); return false; }
    boxOpened.add(`${id}#${r.id}`);
    if (!o.printed) {
      out(`\n${name}\n`);
      for (const l of renderQuestion(r)) out(`${l}\n`);
    }
    const qs = recordQuestions(r);
    const picks: AnswerPick[] = [];
    for (const [n, q] of qs.entries()) {
      const which = qs.length > 1 ? `question ${n + 1} of ${qs.length}` : `#${r.id}`;
      let pick: AnswerPick | null = null;
      let other = false;
      if (activeInk && !outRedirect && q.options.length && !q.multi) {
        const view = activeInk;
        const rows = [...q.options.map((x) => ({ label: `${x.key}  ${x.label}`, detail: x.recommended ? 'recommended' : '' })), { label: 'other…', detail: 'type your own answer' }];
        const i = await new Promise<number | null>((resolve) => {
          let done = false;
          const finish = (v: number | null): void => { if (!done) { done = true; resolve(v); } };
          view.openDrawer({
            title: `${name} asks you · ${which}`,
            hint: '↑↓ Tab · Enter answers · ? why · Esc later',
            header: () => q.text || cleanCell(textArg(objArg(r.arguments).headline)),
            items: () => rows,
            start: Math.max(0, q.options.findIndex((x) => x.recommended)),
            key: (ch) => {
              if (ch === '/') {
                view.closeDrawer();
                view.fill('/');
                return true;
              }
              if (ch !== '?') return false;
              out(`${renderTaskRecord(r).join('\n')}\n`);
              return true;
            },
            pick: (k) => { finish(k); view.closeDrawer(); },
            closed: () => finish(null),
          });
        });
        if (i === null) return notYet();
        if (i < q.options.length) pick = { key: q.key, option: q.options[i].key };
        else other = true;
      }
      if (!pick) {
        const hint = !q.options.length ? 'your answer' : q.multi ? 'numbers or keys, comma-separated, or your own words' : `1–${q.options.length}, an option's key, or your own words`;
        const rec = q.multi || other ? -1 : q.options.findIndex((x) => x.recommended);
        let typed = '';
        try { typed = await ask(`${qs.length > 1 && q.text ? `${q.text} ` : ''}your answer (${hint})${rec >= 0 ? ` [${rec + 1}]` : ''}: `); } catch { return notYet(); }
        pick = parsePick(q, typed.trim() || (rec >= 0 ? String(rec + 1) : ''));
        if (!pick) return notYet();
      }
      picks.push(pick);
    }
    try {
      const res = await c.taskInput(id, answerText(r, picks));
      out(`(answered #${r.id} — ${deliveryText(res)})\n`);
    } catch (e) {
      out(`not sent: ${cleanCell(plainError(e))}\n`);
      return false;
    }
    const after = await c.getTask(id).catch(() => null);
    if (after) work.saw(after);
    return true;
  };
  const followTaskView = async (id: string, shown: Set<number>, first: { task?: HarnessTask; turn?: Promise<string | null> } = {}): Promise<void> => {
    for (let round = 0; round < 50; round++) {
      const t = round === 0 && first.task ? first.task : await s.client?.getTask?.(id).catch(() => null);
      if (!t) return;
      let state: string | null = t.state;
      if (t.state === 'working' || t.state === 'queued') {
        watching = id;
        try { state = await watchTask(s, id, irq, process.stdin.isTTY ? taskBusy(id) : undefined, shown, round === 0 ? first : {}, (d) => onStep(id, d)); } finally { watching = null; }
      }
      if (state === 'left' && credFor === id) {
        for (const [rid, from] of credFrom) if (from === id) credStopped.add(rid);
        credFor = null;
        leavingByCommand = false;
        await offerCredentials();
        continue;
      }
      if (state === 'asks' || (state === 'left' && askingFor === id)) {
        const printed = state === 'asks';
        askingFor = null;
        leavingByCommand = false;
        await answerFlow(id, { printed });
        for (const r of (await s.client?.getTask?.(id).catch(() => null))?.records ?? []) shown.add(r.id);
        continue;
      }
      if (state === 'left') {
        const byCommand = leavingByCommand;
        leavingByCommand = false;
        if (byCommand) { resumeAfter = id; return; }
        await stopTaskRun(id);
        return;
      }
      if (state !== 'needs-input') return;
      if (!(await answerFlow(id, { printed: true }))) return;
    }
  };
  const enterSession = async (hit: Pick<AgentSession, 'id' | 'title'>): Promise<void> => {
    if (hit.id !== s.sessionId) void leaveTask();
    const c = s.client;
    if (isTaskSession(hit.id) && c?.getTask) {
      const conv = c.sessionMessages ? readConversationKept(c, `${s.agentId}:${hit.id}`, hit.id) : undefined;
      conv?.catch(() => undefined);
      const turn = openTaskTurn(c, hit.id);
      const t = await c.getTask(hit.id);
      s.sessionId = hit.id; s.sessionTitle = t.title;
      pinPlan(t);
      await sessionScreen(s, t.state === 'archived' || t.put_away ? '(a task, put away: what you type reopens it and it carries on)' : '(a task: it works on its own; what you type goes to it; Esc stops its run)', conv);
      for (const l of renderTask(t, { compact: true })) out(`${l}\n`);
      const shown = new Set([...(t.records ?? []), ...(t.outcome ?? [])].map((r) => r.id));
      await followTaskView(hit.id, shown, { task: t, turn });
      return;
    }
    s.sessionId = hit.id === 'owner-chat' ? undefined : hit.id; s.sessionTitle = hit.id === 'owner-chat' ? undefined : hit.title;
    activeInk?.setPlan(null);
    await sessionScreen(s);
  };
  const openWorkList = async (): Promise<void> => {
    const view = activeInk;
    const c = s.client;
    if (!view || !c?.listTasks || !c.sessions) return;
    const [tasks, listed, acts] = await Promise.all([
      c.listTasks({ limit: 100 }).catch(() => [] as HarnessTask[]),
      c.sessions().catch(() => [] as AgentSession[]),
      c.activities ? c.activities({ status: 'in_progress', limit: 50 }).catch(() => [] as AgentActivityInfo[]) : Promise.resolve([] as AgentActivityInfo[]),
    ]);
    for (const t of tasks) work.saw(t);
    const sessions = listed.some((x) => x.id === 'owner-chat') ? listed : [{ id: 'owner-chat', kind: 'owner', title: '', state: 'idle', created_at: 0, updated_at: 0 } as AgentSession, ...listed];
    const running = new Set(acts.filter((a) => a.type === 'turn' && a.session).map((a) => a.session as string));
    const here = s.sessionId ?? 'owner-chat';
    const rows = workRows({ tasks, sessions, running, steps: lastStep, here, now: Date.now() });
    const choice = await new Promise<{ row: WorkRow; archive: boolean } | null>((resolve) => {
      let done = false;
      const finish = (v: { row: WorkRow; archive: boolean } | null): void => { if (!done) { done = true; resolve(v); } };
      view.openDrawer({
        title: 'tasks and sessions',
        hint: '↑↓ · Enter opens or answers · a archives · Esc',
        header: () => workCounts(rows),
        items: () => rows.map((r) => ({ label: r.label, detail: r.detail })),
        empty: 'nothing yet — /tasks new <what to do>',
        start: Math.max(0, rows.findIndex((r) => r.group === 'needs') >= 0 ? rows.findIndex((r) => r.group === 'needs') : rows.findIndex((r) => r.id === here)),
        key: (ch, _key, at) => {
          if (ch !== 'a' || rows[at]?.kind !== 'task' || rows[at].group === 'away') return false;
          finish({ row: rows[at], archive: true });
          view.closeDrawer();
          return true;
        },
        pick: (i) => { if (rows[i]) { finish({ row: rows[i], archive: false }); view.closeDrawer(); } },
        closed: () => finish(null),
      });
    });
    if (!choice) return;
    const { row } = choice;
    if (choice.archive) {
      if (!(await confirmImpact([`archive ${row.title}: its run stops, its open questions close and reminders it set no longer reach it (what you write to it reopens it)`]))) { out('not archived\n'); return; }
      try { await c.archiveTask?.(row.id); out(`${row.title} — archived\n`); } catch (e) { out(`(archive failed: ${cleanCell(plainError(e))})\n`); }
      const after = await c.getTask?.(row.id).catch(() => null);
      if (after) work.saw(after);
      return;
    }
    if (row.kind === 'task' && row.group === 'needs') {
      const answered = await answerFlow(row.id);
      if (answered && s.sessionId === row.id) {
        const shown = new Set<number>((await c.getTask?.(row.id).catch(() => null))?.records?.map((x) => x.id) ?? []);
        await followTaskView(row.id, shown);
      }
      return;
    }
    if (row.id === here) return;
    await enterSession({ id: row.id, title: row.title });
  };
  const busyEntries = (view: TurnView, steering: Steering | null, onTake?: () => void) => (e: Entry): boolean => {
    const t = e.text.trim();
    if (!t) return true; // an empty Enter during a turn: nothing to send or queue
    // A file dragged in goes with the message, which is not inserted into
    // the turn: it waits for the next one (its path is no command either).
    if (findDroppedFiles(t).some((p) => typeof p !== 'string')) return false;
    if (commandEntry(e)) {
      if (LEAVES_TASK_VIEW.test(t) && irq.streaming) {
        view.note(`(left the turn — it carries on; ${t.split(/\s+/)[0]} runs now)`);
        irq.detach = true;
        irq.streaming.abort();
        return false;
      }
      if (readOnlyCommand(t)) { runNow(t, view); return true; }
      // A switch by number with no list shown yet: the list now, so the
      // number counts in it when the switch runs (no question then).
      if (/^\/sessions\s+switch\s+\d+\b/.test(t) && !sessionsShown && s.client?.sessions) runNow('/sessions', view);
      view.note(`(${t.split(/\s+/)[0]} runs when this turn ends)`);
      return false;
    }
    if (!steering) return false;
    onTake?.();
    steering.take(e);
    return true;
  };
  /** Steering into the running owner-chat turn (0g-harness, on a terminal):
   *  an inserted message is read before the turn's next model call. */
  const makeSteering = (view: TurnView, after: FollowUp[]): Steering | null => {
    const steer = s.client?.steer && process.stdin.isTTY ? s.client.steer : undefined;
    if (!steer) return null;
    const texts: string[] = [];
    const next: string[] = [];
    const unread: Array<{ id: string; text: string; turn?: string }> = [];
    const inflight = new Set<Promise<void>>();
    const unshow = (text: string): void => {
      const i = texts.indexOf(text);
      if (i >= 0) texts.splice(i, 1);
    };
    const back = (e: Entry, why: string): void => {
      view.note(`(not inserted${why ? `: ${cleanCell(why)}` : ''} — it waits for the next turn)\n`);
      (ask as Ask).later?.(e);
      view.refresh();
    };
    // ↑: the newest one taken as a new message comes back only if the agent's
    // copy (its queued response) can be cancelled; it is never copied.
    const held = {
      count: (): number => next.length,
      takeBack: (): boolean => {
        const text = next[next.length - 1];
        if (text === undefined) return false;
        const f = after.find((x) => x.why === 'idle' && x.texts.includes(text));
        const c = s.client;
        const already = (): void => view.note("(that one is already with the agent — it runs next; Esc stops it)");
        if (!f || !c?.cancelTask) { already(); return true; }
        void (async () => {
          const t = c.task ? await c.task(f.id).catch(() => null) : null;
          const ok = (!c.task || t?.status === 'queued') && await c.cancelTask!(f.id).then((r) => r.status === 'cancelled', () => false);
          if (!ok || !next.includes(text)) { already(); return; }
          next.splice(next.lastIndexOf(text), 1);
          f.texts.splice(f.texts.indexOf(text), 1);
          if (!f.texts.length) after.splice(after.indexOf(f), 1);
          (ask as Ask).putBack?.(text);
          view.refresh();
        })();
        return true;
      },
    };
    return {
      texts,
      next,
      held,
      take(e) {
        if (view.live) {
          texts.push(e.text);
          view.refresh();
        } else {
          out('\n↳ inserted — the agent reads it at its next step\n');
        }
        const sent = steer(e.text).then(
          (r) => {
            if (r.merged && r.id) { unread.push({ id: r.id, text: e.text, turn: r.turn }); return; }
            unshow(e.text);
            // Shown as waiting for its turn; what the agent said comes after
            // the message, when its turn is followed (followUpNote).
            if (r.queued) {
              next.push(e.text);
              view.refresh();
              addFollowUp(after, r.queued, e.text, 'idle', { reason: r.reason });
              return;
            }
            back(e, r.reason ?? '');
          },
          (err: Error) => { unshow(e.text); back(e, err.message); },
        );
        inflight.add(sent);
        void sent.finally(() => inflight.delete(sent));
      },
      read() {
        unread.shift();
        return texts.shift();
      },
      // Not read when the turn ended: the agent answers it in a turn after
      // this one, which may answer several (one follow-up, followed once).
      async settle(list, failed) {
        const left = unread.splice(0);
        if (!s.client?.steerState) return;
        for (const u of left) {
          let st: SteerState | null = null;
          for (let i = 0; i < 20; i++) {
            st = await s.client.steerState(u.id).catch(() => null);
            if (!st || st.state !== 'pending') break;
            await new Promise((r) => setTimeout(r, 150));
          }
          const follow = steerFollowUp(u.turn, st);
          if (follow) addFollowUp(list, follow, u.text, 'unread', { failed });
        }
      },
      // Esc cancelled the turn: ask the agent what became of each one not
      // read. 0g-harness drops them with the cancel (#12 on) and says so; an
      // older one leaves them pending and gives them to its next turn, so
      // those are not put back.
      async stop(list) {
        if (inflight.size) await Promise.race([Promise.allSettled([...inflight]), new Promise((r) => setTimeout(r, 3000))]);
        texts.splice(0);
        const left = unread.splice(0);
        const stateOf = async (id: string): Promise<SteerState | null> => {
          if (!s.client?.steerState) return null;
          let st: SteerState | null = null;
          for (let i = 0; i < 5; i++) {
            st = await s.client.steerState(id).catch(() => null);
            if (!st || st.state !== 'pending') break;
            await new Promise((r) => setTimeout(r, 150));
          }
          return st;
        };
        const r = stoppedSteers(left, await Promise.all(left.map((u) => stateOf(u.id))));
        for (const t of r.turns) addFollowUp(list, t.turn, t.text, 'unread');
        return r;
      },
    };
  };
  /** The agent read an inserted message. */
  const readNote = (view: TurnView, text: string | undefined): void => {
    // Under the Ink view the message moves from the waiting rows into the transcript.
    if (activeInk && text) { activeInk.owner(text); return; }
    if (!view.live) { view.note('  ↳ (read)\n'); return; }
    // A read this CLI did not insert (one left over from an earlier turn): no line.
    if (!text) return;
    const line = `↳ read by the agent: ${oneLine(text)}`;
    // At this point of the reply: after what it has written so far.
    if (view.after) view.after(line);
    else view.note(line);
  };
  /** Follow the turns that answer inserted messages; more inserted while
   *  following one join the list. */
  const followUps = async (after: FollowUp[]): Promise<void> => {
    for (let i = 0; i < after.length; i++) {
      const f = after[i];
      (s.tasks ??= []).push({ id: f.id, prompt: '(inserted)', at: Date.now() });
      // What it answers (under the Ink view the messages go to the transcript
      // as the owner's; at readline's prompt one line each), then what
      // became of it.
      if (activeInk) for (const t of f.texts) activeInk.owner(t);
      else if (process.stdout.isTTY) for (const t of f.texts) out(`↳ ${oneLine(t)}\n`);
      const note = followUpNote(f, !!s.client?.followTask);
      if (note) out(`${note}\n`);
      if (!s.client?.followTask) continue;
      const fac = new AbortController();
      irq.streaming = fac;
      let steering: Steering | null = null;
      const view = openTurn(s, () => steering?.texts ?? [], !!(s.client?.steer && process.stdin.isTTY), () => steering?.next ?? []);
      steering = makeSteering(view, after);
      if (process.stdin.isTTY) { (ask as Ask).whileBusy?.(busyEntries(view, steering)); (ask as Ask).held = steering?.held ?? null; }
      const say = sayer(view);
      let stopped = false;
      let followFailed = false;
      try {
        const onActivity = (label: string, detail?: AgentActivityDetail): void => {
          if (label === 'steer received') readNote(view, steering?.read());
          else { view.activity?.(label, detail); onBrowserHandoff(detail, s.url, (t) => view.note(t), undefined, undefined, { turn: f.id, full: fullResults(s.client, f.id) }); }
        };
        for await (const delta of s.client.followTask(f.id, { signal: fac.signal, onActivity })) say(delta);
        view.end();
        out('\n');
      } catch (e) {
        view.end();
        stopped = fac.signal.aborted;
        followFailed = !stopped;
        if (stopped) {
          // Esc stops this turn, and the ones after it for messages not read
          // yet; those messages come back to edit.
          const ok = await s.client.cancelTask?.(f.id).then((t) => t.status === 'cancelled' || t.status === 'completed', () => false);
          out(ok ? '\n⏹ interrupted — the turn stopped\n' : `\n(stopped watching — it may still be running; /cancel ${f.id} stops it)\n`);
          const left = await steering?.stop(after);
          const rest = after.splice(i + 1).filter((r) => r.id !== f.id);
          for (const r of rest) await s.client.cancelTask?.(r.id).catch(() => undefined);
          for (const t of left?.read ?? []) out(`↳ read by the agent: ${oneLine(t)}\n`);
          const back = s.screen?.interrupted?.([...(left?.back ?? []), ...rest.flatMap((r) => r.texts)]);
          if (back) out(`${back}\n`);
          const kept = keptNote(left?.kept ?? []);
          if (kept) out(`${kept}\n`);
        } else {
          const empty = await emptyTurnText(s.client, f.id, e);
          out(`\n${empty ?? await turnFailureText(s, (e as Error).message)}\n`);
        }
      } finally {
        view.end();
        irq.streaming = null;
        (ask as Ask).whileBusy?.(null); (ask as Ask).held = null;
      }
      if (!stopped) await steering?.settle(after, followFailed);
    }
  };
  // The session's lines have a history of their own (per agent): ↑ at the
  // manager never brings back a session's /back or messages, nor the other way.
  const rlHistory = (activeRl as unknown as { history?: string[] } | null)?.history;
  const managerHistory = rlHistory ? [...rlHistory] : null;
  if (rlHistory) rlHistory.splice(0, rlHistory.length, ...(sessionHistories.get(s.agentId) ?? []));
  try {
  for (;;) {
    activeCompletions = L2_WORDS;
    activeArgs = L2_ARGS;
    if (sessionSealId !== s.sealId) {
      sessionsSeen = [];
      sessionsShown = null;
      tasksSeen = [];
      // Prefetch the session and task lists for Tab; failures just leave them empty.
      s.client?.sessions?.().then((l) => { sessionsSeen = l; }).catch(() => undefined);
      s.client?.listTasks?.({ limit: 50 }).then((l) => { tasksSeen = l.map((t) => t.id); }).catch(() => undefined);
    }
    sessionSealId = s.sealId;
    // While not connected (deploying/stopped/offline) the phase is in flux —
    // auto-refresh before every prompt, printing only when it moves (and
    // connecting the moment it reaches running). Once connected, skip: no
    // per-chat-line attestor round-trip; bare Enter stays the manual refresh.
    if (!s.client) { try { await refreshSession(s, 'moved'); } catch { /* prompt anyway */ } }
    inbox.follow(s.client);
    if (screen.turnRan) {
      screen.turnRan = false;
      checkOutbox();
    }
    flushHeld();
    if (s.client && s.url && !queued.length) await offerCredentials();
    let line: string;
    // A multiline document stays a message. A single slash command keeps
    // its meaning even when its text or arguments came from the clipboard.
    let asMessage = false;
    const typedAhead = queued.length + ((ask as Ask).queued?.().length ?? 0);
    if (resumeAfter && !typedAhead) {
      const id = resumeAfter;
      resumeAfter = null;
      const t = s.sessionId === id && s.client?.getTask ? await s.client.getTask(id).catch(() => null) : null;
      if (t && (t.state === 'working' || t.state === 'queued')) {
        await followTaskView(id, new Set([...(t.records ?? []), ...(t.outcome ?? [])].map((r) => r.id)));
        continue;
      }
    }
    const boxFor = !typedAhead && activeInk && !outRedirect && !activeInk.drawerOpen ? nextBox() : undefined;
    if (boxFor) {
      line = `/answer ${boxFor}`;
    } else if (queued.length) {
      line = queued.shift()!;
      if (activeInk) activeInk.owner(line);
      else out(`\nagent ${s.agentId}${sessionLabel(s)} › ${line}\n`);
    } else {
      // What arrived while credential requests were looked at, too.
      flushHeld();
      atPrompt = true;
      // The prompt is back: a notice from here on is not the last command's output.
      activeInk?.endRun();
      try {
        const q = activeInk ? INK_PROMPT : `\n${screen.prompt(false)}`;
        const entry = (ask as Ask).message ? await (ask as Ask).message!(q) : { text: await ((ask as Ask).main ?? ask)(q), multi: false, pasted: false };
        line = entry.text.trim();
        asMessage = (entry.multi || entry.pasted) && !commandEntry(entry);
      } finally {
        atPrompt = false;
      }
    }
    if (!line) {
      // Bare Enter = live status refresh (phase moves on its own during
      // deploying/provisioning; the entry card only showed the initial one).
      try {
        await refreshSession(s);
      } catch {
        s.stale = true;
        if (activeInk) activeInk.refresh();
        else out(`  phase   ${s.phase} (refresh failed — attestor unreachable)\n`);
      }
      continue;
    }
    // Files dragged into the terminal (or pasted paths) go with this message,
    // with no /attach step (attach.ts findDroppedFiles). A line that starts
    // with one is a message, not a command.
    const dropped = s.client?.uploadFile ? findDroppedFiles(line) : [];
    const carriesFiles = dropped.some((p) => typeof p !== 'string');
    const done = await runCommand(line, asMessage || (carriesFiles && typeof dropped[0] !== 'string'));
    if (done === 'back') return;
    if (done === 'next') continue;

    // a chat turn (interruptible)
    if (!s.client) { out(`agent is ${s.phase} — /start or /reset before chatting\n`); continue; }
    if (carriesFiles) {
      // Each dropped file joins the staged ones (attach.ts stageDropped); one
      // that cannot go sends nothing.
      const r = stageDropped(dropped, (s.attached ??= []), (one) => out(`attached ${cleanCell(one.name)} (${one.image ? 'image' : 'file'})\n`));
      if ('refused' in r) { out(`not sent: ${cleanCell(r.refused)}\n`); continue; }
      line = r.text;
    }
    if (isTaskSession(s.sessionId) && s.client.taskInput && s.client.getTask) {
      const id = s.sessionId;
      let sent = line;
      let images: ChatImage[] = [];
      if (s.attached?.length) {
        try {
          ({ text: sent, images } = await prepareAttachments(s.attached, line, s.client, (a) => out(`uploaded ${cleanCell(a.name)}\n`)));
        } catch (e) {
          out(`not sent: ${cleanCell((e as Error).message)} — the attachments stay staged (/attach lists them)\n`);
          continue;
        }
      }
      let r: Awaited<ReturnType<NonNullable<typeof s.client.taskInput>>>;
      try {
        r = await s.client.taskInput(id, sent, images.length ? { images } : {});
      } catch (e) {
        out(`not sent: ${cleanCell(plainError(e))}${s.attached?.length ? ' — the attachments stay staged (/attach lists them)' : ''}\n`);
        continue;
      }
      s.attached = [];
      out(`(sent to the task — ${deliveryText(r)})\n`);
      const shown = new Set<number>((await s.client.getTask(id).catch(() => null))?.records?.map((x) => x.id) ?? []);
      await followTaskView(id, shown);
      continue;
    }
    if (s.sessionId && s.client.promptSession && s.client.followTask) {
      await chatInSession(s, line, irq, process.stdin.isTTY ? (v) => busyEntries(v, null) : undefined);
      continue;
    }
    if (!s.client.chatStream) { out('(chat unavailable on this agent)\n'); continue; }
    // Attachments go with this message: images inside it, other files
    // uploaded first and named in its text. A failed upload sends nothing
    // and keeps them staged.
    let sent = line;
    let images: ChatImage[] = [];
    if (s.attached?.length) {
      try {
        ({ text: sent, images } = await prepareAttachments(s.attached, line, s.client, (a) => out(`uploaded ${cleanCell(a.name)}\n`)));
      } catch (e) {
        out(`not sent: ${cleanCell((e as Error).message)} — the attachments stay staged (/attach lists them)\n`);
        continue;
      }
      s.attached = [];
    }
    messages.push({ role: 'user', content: sent });
    // LEGACY(framework-migration): openclaw's selector, sent below.
    // `model` is a per-framework selector some gateways require (openclaw
    // does; 0g-harness and the prime bridge ignore it). Sent when the row
    // names the framework.
    // The turns that answer messages inserted into this one and not read
    // (or taken as a new message), followed here once this turn ends.
    const after: FollowUp[] = [];
    for (;;) {
      const ac = new AbortController();
      irq.streaming = ac;
      // Inserted into this turn and not read yet (texts, as typed): shown
      // above the live prompt until the agent reads them.
      let steering: Steering | null = null;
      const view = openTurn(s, () => steering?.texts ?? [], !!(s.client.steer && process.stdin.isTTY), () => steering?.next ?? []);
      // The turn's id on the responses transport (onTask).
      let taskId: string | null = null;
      const say = sayer(view);
      let reply = '';
      let interrupted = false;
      let failure: string | null = null;
      // ── Live status line (CC-style) ────────────────────────────────────
      // An agent turn spends most of its time producing NOTHING visible —
      // model thinking, tools running. One transient line keeps the wait
      // legible: a spinner, what it's doing (last activity label, or
      // "thinking" as the default guess), elapsed seconds, and the way out.
      //     ⠹ running a command… (14s · esc to interrupt)
      // Repainted once a second; any real output erases it. TTY only —
      // pipes get the clean payload. Under the live prompt it is a row above
      // the prompt, which itself says Esc stops.
      const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
      const turnT0 = Date.now();
      let spin = 0;
      let status = 'thinking';
      let sawToolActivity = false;
      // The turn's word (turnWords.ts) and its output tokens, read once its id is known.
      const word = view.word ?? pickTurnWord();
      let tokens = '';
      const clearActivity = (): void => view.status(null);
      const paintStatus = (): void => {
        if (!process.stdout.isTTY || ac.signal.aborted) return;
        spin = (spin + 1) % SPIN.length;
        // Never over the agent's own partial line: break to a fresh one
        // first (the visual break marks where the status began).
        view.status(`${SPIN[spin]} ${statusWord(status, word)}… (${elapsedText(Date.now() - turnT0)}${tokens ? ` · ${tokens}` : ''}${view.live ? (view.stopHint ?? '') : ' · esc to interrupt'})`, !!reply && !reply.endsWith('\n'));
      };
      const meter = tokenMeter(s.client, (t) => { tokens = t; view.tokens?.(t); });
      // Steering (0g-harness, on a terminal): a message the owner finishes
      // while the turn runs goes into it, read before its next model call. A
      // command alone on its line never does (busyEntries); an empty Enter
      // and what Tab queues wait for the next turn.
      steering = makeSteering(view, after);
      if (process.stdin.isTTY) { (ask as Ask).whileBusy?.(busyEntries(view, steering, clearActivity)); (ask as Ask).held = steering?.held ?? null; }
      const onActivity = process.stdout.isTTY
        ? (label: string, detail?: AgentActivityDetail): void => {
            if (label === 'steer received') {
              // The agent read an inserted message.
              clearActivity();
              readNote(view, steering?.read());
              return;
            }
            // A view that shows the turn's tool calls sees every label, and what the agent says of it.
            view.activity?.(label, detail);
            // The agent handed its browser to the owner: said, and its standby page opened here (handoff.ts).
            onBrowserHandoff(detail, s.url, (t) => view.note(t), undefined, undefined, taskId ? { turn: taskId, full: fullResults(s.client, taskId) } : {});
            // LEGACY(framework-migration): the prime and hermes dialects.
            // "did work this turn" detector, across bridges' label dialects:
            // 0g-harness "tool/call bash", prime "tool_execution_start — bash" /
            // "bash_command_start", hermes "tool/call web_search". Thinking
            // alone doesn't count — a think-only turn with no output is still
            // a failure worth reporting.
            if (/tool|bash|subagent|rlm_child/i.test(label) && label !== 'thinking') sawToolActivity = true;
            if (label.startsWith('turn/end')) { clearActivity(); return; }
            status = cleanCell(liveActivityText(label, detail));
            paintStatus();
          }
        : undefined;
      // Ticker: repaint elapsed/spinner during silence. Starts after a short
      // grace (instant replies never see it), stops at first delta unless the
      // agent goes silent again mid-turn (tools) — then the last label keeps
      // counting.
      let lastOutputAt = Date.now();
      const ticker = process.stdout.isTTY
        ? setInterval(() => {
            if (ac.signal.aborted) return;
            if (Date.now() - lastOutputAt >= 2000) paintStatus();
          }, 1000)
        : null;
      try {
        const opts = {
          // LEGACY(framework-migration): openclaw's `model` selector.
          ...(s.framework ? { model: s.framework } : {}),
          ...(s.thinking ? { thinking: s.thinking } : {}),
          signal: ac.signal,
          ...(onActivity ? { onActivity } : {}),
          ...(images.length ? { images } : {}),
          onNotice: (n: ChatNotice): void => {
            const ignored = ignoredText(n);
            if (ignored) { clearActivity(); view.note(ignored); }
            if (n.imagesSavedAsFiles?.length) {
              clearActivity();
              view.note(`\n(this model can't see images — saved as files the agent can read: ${n.imagesSavedAsFiles.map((f) => cleanCell(basename(f))).join(', ')}. A model that takes images sees them, e.g. /settings model=glm-5.3-flash)\n`);
            }
            if (n.outboxFiles?.length) {
              outboxNames = [...new Set([...n.outboxFiles, ...outboxNames])];
              // Saved by themselves when the turn ends (checkOutbox), and said so then.
              if (!(outbox && filesAuto)) {
                clearActivity();
                view.note(`\n(the agent left ${n.outboxFiles.length === 1 ? 'a file' : 'files'} for you: ${n.outboxFiles.map(cleanCell).join(', ')} — ${activeInk ? 'Ctrl-O opens them' : `/download <name> saves ${n.outboxFiles.length === 1 ? 'it' : 'one'} here`})\n`);
              }
            }
          },
          // Responses transport only: remember the server-side task id, so
          // Esc cancels THIS task and /tasks//result can re-attach to it.
          onTask: (id: string): void => {
            s.currentTask = id;
            taskId = id;
            meter.start(id);
            (s.tasks ??= []).push({ id, prompt: line.slice(0, 60), at: Date.now() });
          },
        };
        for await (const delta of s.client.chatStream(messages, opts)) {
          clearActivity();
          say(delta); reply += delta;
          lastOutputAt = Date.now();
          status = 'writing';
        }
        clearActivity();
      } catch (e) {
        clearActivity();
        // What follows prints below the turn: the live prompt goes first.
        view.end();
        if (((e as Error).name === 'AbortError' || ac.signal.aborted) && irq.detach) {
          irq.detach = false;
          out('\n(the turn carries on on the agent — its reply stays in the main session)\n');
        } else if ((e as Error).name === 'AbortError' || ac.signal.aborted) {
          interrupted = true;
          // Esc means "stop the TASK", not "stop watching": tearing down the
          // HTTP stream alone leaves the turn running server-side (on the
          // responses transport that survival is the FEATURE). Cancel by task
          // id when we have one (works on all four frameworks), else fall
          // back to the bridge-wide /v1/interrupt.
          // LEGACY(framework-migration): "all four frameworks".
          const stopped: { aborted: boolean; note?: string } | null | undefined =
            s.currentTask && s.client.cancelTask
              ? await s.client.cancelTask(s.currentTask).then(
                  (t) => ({ aborted: t.status === 'cancelled' || t.status === 'completed' }),
                  () => null,
                )
              : await s.client.interrupt?.().catch(() => null);
          // LEGACY(framework-migration): the `disconnects` note test, for openclaw/hermes.
          // No /v1/interrupt endpoint (openclaw/hermes serve their own /v1
          // directly): both stop the turn on client disconnect — openclaw via
          // watchClientDisconnect→AbortController, hermes via its abandoned-SSE
          // hard-interrupt + reap — so the disconnect Esc just did IS the stop.
          out(stopped?.aborted || (stopped && /disconnects/.test(stopped.note ?? ''))
            ? '\n⏹ interrupted — the task stopped (already-executed actions are not rolled back)'
            : `\n(interrupted the stream — but the task may still be running${stopped?.note ? `: ${cleanCell(stopped.note)}` : ''}; /cancel stops it${s.client?.cancelTask ? '' : ' (bare form — this image has no per-id cancel)'})`);
          // Not read before Esc (the agent drops it), and the turns that would
          // answer messages sent meanwhile: stopped, and back to edit.
          const left = await steering?.stop(after);
          const rest = after.splice(0);
          for (const r of rest) await s.client.cancelTask?.(r.id).catch(() => undefined);
          for (const t of left?.read ?? []) out(`\n↳ read by the agent: ${oneLine(t)}`);
          const back = screen.interrupted?.([...(left?.back ?? []), ...rest.flatMap((r) => r.texts)]);
          if (back) out(`\n${back}`);
          const kept = keptNote(left?.kept ?? []);
          if (kept) out(`\n${kept}`);
        } else if (/lost the agent while following/.test((e as Error).message)) {
          // Responses transport: the SDK already auto-resumed through drops
          // and only gives up after repeated reconnect failures — the agent
          // (or the network to it) is down, but the task itself may well
          // still be running inside the container.
          out(`\n(lost the connection after ${Math.round((Date.now() - turnT0) / 1000)}s of retrying — the task likely CONTINUES on the agent. /result re-attaches when it's reachable again; /tasks lists this session's tasks)${failureDetail(e, s.client?.task ? 'responses' : 'chat')}\n`);
          messages.push({ role: 'assistant', content: `${reply} [connection lost mid-turn — task continued server-side]` });
          break;
        } else if (/fetch failed|terminated|ECONNRESET|socket|network|aborted by the server|other side closed/i.test((e as Error).message)) {
          // Connection dropped WITHOUT the user asking (proxy duration caps,
          // network blips, sleep). The bridges deliberately keep the turn
          // running through disconnects (only /v1/interrupt stops work), so
          // this is a lost window, not a failed task — say so instead of
          // crying failure, and route the user to the reattach paths.
          // The hint must match the transport: on the responses transport
          // the task survives and /result re-attaches; on plain chat/
          // completions (no task surface) the turn dies with the connection
          // and the old advice — send a message to see if the agent answers —
          // was the working one.
          const hint = s.client?.task
            ? `Re-attach with /result${s.currentTask ? ` ${s.currentTask}` : ''}; /agentlog shows its log; /cancel${s.currentTask ? ` ${s.currentTask}` : ''} stops it`
            : 'the turn stopped with it (no task surface on this image) — send a message to see if the agent answers; /agentlog shows its log';
          out(`\n(connection dropped after ${Math.round((Date.now() - turnT0) / 1000)}s — ${s.client?.task ? `the task CONTINUES on the agent${s.currentTask ? ` as ${s.currentTask}` : ''}. ${hint}` : hint})${failureDetail(e, s.client?.task ? 'responses' : 'chat')}\n`);
          messages.push({ role: 'assistant', content: `${reply} [connection dropped mid-turn — task continued server-side]` });
          break;
        } else {
          failure = (e as Error).message;
        }
      } finally {
        if (ticker) clearInterval(ticker);
        meter.stop();
        clearActivity();
        view.end();
        irq.streaming = null;
        s.currentTask = null;
        (ask as Ask).whileBusy?.(null); (ask as Ask).held = null;
      }
      // Inserted but not read: the turn ended first, so the agent answers it
      // in a turn after this one (an interrupt drops it instead).
      if (!interrupted) await steering?.settle(after, !!failure);
      // No text because the model's output budget ran out: say so plainly.
      if (failure && /without any output/.test(failure)) {
        const empty = await emptyTurnText(s.client, taskId);
        if (empty) { out(`${reply ? '\n' : ''}${empty}`); failure = null; }
      }
      // A turn that ran tools but produced no text is WORK, not failure —
      // 0g-harness agents legitimately end tool-only turns silently. Say what
      // happened instead of crying wolf (the true-failure path — no deltas,
      // no activity — still reports as an error).
      // Displaced by another window (occupancy.go): WeChat semantics — this
      // window bows out to the manager (same exit as /back; the try/finally
      // still releases the Esc brake). Entering the session again claims the
      // seat back.
      if (failure) {
        const d = await displacedSeat(failure, 'continue chatting', 'leaves the session');
        if (d === 'reclaimed') continue;
        if (d === 'left') return;
      }
      if (failure && sawToolActivity && /without any output/.test(failure)) {
        out('\n(the agent ran tools this turn but wrote no reply — /agentlog shows what it did)');
        failure = null;
      }
      // The catch-all failure — a model the backend rejects (e.g. a catalog
      // max_tokens over the model's real cap), a bad key, an upstream 400 —
      // arrives here as the gateway's terse transcript ("LLM request failed"),
      // while the actual cause (the 400 body) is only in the container log. A
      // turn that fails EVERY time is usually the model or config it was just
      // given, so point at the log the way the connection-drop branches do.
      if (failure) {
        out(`\n${await turnFailureText(s, failure)}`);
      } else if (!interrupted) {
        s.lastFailKind = null;
      }
      out('\n');
      messages.push({ role: 'assistant', content: interrupted ? `${reply} [interrupted]` : reply });
      break;
    }
    await followUps(after);
  }
  } finally {
    irq.brake = null; // leaving the session: idle-Esc no longer targets this agent
    if (rlHistory && managerHistory) {
      sessionHistories.set(s.agentId, [...rlHistory]);
      rlHistory.splice(0, rlHistory.length, ...managerHistory);
    }
    inbox.stop();
    if (outboxTimer) clearInterval(outboxTimer);
    clearInterval(boxTimer);
    if (phaseTimer) clearInterval(phaseTimer);
    if (cardTimer) clearInterval(cardTimer);
    onCtrlO = null;
    activeInk?.closeDrawer();
    if (phaseWatch) { clearTimeout(phaseWatch); phaseWatch = null; }
    s.screen = undefined;
  }
}
