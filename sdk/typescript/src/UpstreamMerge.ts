/**
 * @file UpstreamMerge.ts
 * @description A clone's upstream merge (docs/clone-merge.md): a clone takes
 * in its source's later versions without losing its own changes. Two views:
 *
 *   - the container's: the status sealed reports on `GET /_seal/merge`
 *     ({@link MergeStatus}; sealed/internal/merge/status.go);
 *   - the chain's: the clone's `upstream` iData entry names the source and a
 *     digest of the source version last merged, so whether the source has
 *     moved on is read from the chain alone ({@link upstreamDigest},
 *     {@link upstreamRecordOf}; sealed/internal/uploader/upstream.go).
 */

import { concat, keccak256, type Hash } from 'viem';

/** Where a merge stands; the last three are end states. */
export type MergeState = 'checking' | 'pulling' | 'merging' | 'applying' | 'committed' | 'nothing-new' | 'failed';

/** The states a merge ends in. */
export const MERGE_END_STATES: readonly MergeState[] = ['committed', 'nothing-new', 'failed'];

/** Whether `state` is an end state (anything else: the merge still runs). */
export function mergeEnded(state: string): boolean {
  return (MERGE_END_STATES as readonly string[]).includes(state);
}

/**
 * The current or last merge on an agent's container. `reason` says why a
 * merge failed; `summary` is the merge task's report (written by the agent:
 * clean it before printing it) or what a merge with nothing for the agent
 * did; `note` what the merge could not use; `units` how many units code took
 * as they are (`auto`) and how many the agent merges (`agent`); `deferred`
 * the units a committed merge left for the owner (the clone kept its own
 * version; the next merge brings them back: names written by sealed from
 * the agent's DEFERRED, clean them before printing). Times are
 * unix seconds. A runtime newer than this SDK may report a state it does not
 * name; it is passed on as it is.
 */
export interface MergeStatus {
  mergeId: string;
  state: MergeState;
  reason?: string;
  sourceAgentId?: bigint;
  /** The 0g-harness task the agent merges in (`/tasks`), from `merging` on. */
  taskId?: string;
  startedAt: number;
  updatedAt: number;
  summary?: string;
  note?: string;
  units?: { auto: number; agent: number };
  deferred?: string[];
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function num(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}

/** A positive decimal agentId, as sealed writes one. */
function decimalId(v: unknown): bigint | undefined {
  return typeof v === 'string' && /^[1-9]\d*$/.test(v) ? BigInt(v) : undefined;
}

/** A merge status from the container's JSON; null when it is none. */
export function mergeStatusOf(raw: unknown): MergeStatus | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const mergeId = str(r.merge_id);
  const state = str(r.state);
  if (!mergeId || !state) return null;
  const st: MergeStatus = { mergeId, state: state as MergeState, startedAt: num(r.started_at), updatedAt: num(r.updated_at) };
  const reason = str(r.reason);
  if (reason) st.reason = reason;
  const source = decimalId(r.source_agent_id);
  if (source !== undefined) st.sourceAgentId = source;
  const taskId = str(r.task_id);
  if (taskId) st.taskId = taskId;
  const summary = str(r.summary);
  if (summary) st.summary = summary;
  const note = str(r.note);
  if (note) st.note = note;
  const u = r.units as { auto?: unknown; agent?: unknown } | null | undefined;
  if (u && typeof u === 'object') st.units = { auto: num(u.auto), agent: num(u.agent) };
  if (Array.isArray(r.deferred)) {
    const left = r.deferred.filter((x): x is string => typeof x === 'string' && x.length > 0);
    if (left.length) st.deferred = left;
  }
  return st;
}

/** The role of a clone's upstream record in its iData. */
export const UPSTREAM_ROLE = 'upstream';

const HASH32 = /^0x[0-9a-fA-F]{64}$/;

/**
 * The roles an upstream merge takes — a copy of sealed's `merge.TrackedRoles`
 * (change both together). An upstream version is these roles' entries only:
 * a source that changed another role (its framework, its own upstream
 * record) has nothing new for its clones.
 */
export const MERGED_ROLES: readonly string[] = ['APPEND_SYSTEM.md', 'skills/', 'memory/', 'memory-public/'];

/**
 * The dataHashes of the {@link MERGED_ROLES} entries of an iData list, in
 * order: what {@link upstreamDigest} takes.
 */
export function mergedRoleHashes(entries: ReadonlyArray<{ dataDescription: string; dataHash: Hash }>): Hash[] {
  return entries.filter((e) => MERGED_ROLES.includes(roleOf(e.dataDescription))).map((e) => e.dataHash);
}

/** LEGACY(framework-migration): the roles only a retired framework has
 *  (sealed legacy.FrameworkOf). */
const RETIRED_FRAMEWORK_ROLES = ['workspace/', 'workspace/skills/', 'workspace/canvas/', 'openclaw.json', 'SOUL.md', 'memories/', 'config.yaml', 'harness_state.json', 'models.json'];

/** LEGACY(framework-migration): whether these iData entries are an agent's on
 *  a retired framework (openclaw, hermes, prime-agent): its own roles among
 *  them. Such an agent at its mint is no base for its 0g-harness files. */
export function mintedOnRetiredFramework(entries: ReadonlyArray<{ dataDescription: string }>): boolean {
  return entries.some((e) => RETIRED_FRAMEWORK_ROLES.includes(roleOf(e.dataDescription)));
}

/** An iData entry's role from its dataDescription JSON; '' when it has none. */
function roleOf(description: string): string {
  try {
    const d = JSON.parse(description) as { role?: unknown } | null;
    return d && typeof d.role === 'string' ? d.role : '';
  } catch {
    return '';
  }
}

/**
 * keccak256 of the dataHashes concatenated in order (32 bytes each): the
 * digest of one iData version, as a clone's upstream record names the source
 * version it merged last. Pass the source's merged-role hashes
 * ({@link mergedRoleHashes} of its `intelligentDatasOf`), in order, to
 * compare its current version with that record.
 */
export function upstreamDigest(dataHashes: readonly Hash[]): Hash {
  for (const h of dataHashes) {
    if (!HASH32.test(h)) throw new Error(`upstreamDigest: ${h} is not a 32-byte hash`);
  }
  return keccak256(dataHashes.length ? concat([...dataHashes]) : '0x');
}

/**
 * What a clone's `upstream` iData entry says on chain: the source it last
 * merged from, the digest of that version (lowercase), and how many units
 * that merge left for the owner (`deferred`, 0 when it names none). Null
 * when the clone has no such entry, or none that parses. The entry's
 * dataDescription: `{"role":"upstream", …, "upstream":{"source":"<decimal>",
 * "digest":"0x…","merge":"<id>","deferred":<n>}}` (merge and deferred left
 * out when empty).
 */
export function upstreamRecordOf(entries: ReadonlyArray<{ dataDescription: string }>): { source: bigint; digest: Hash; deferred: number } | null {
  for (const e of entries) {
    let d: { role?: unknown; upstream?: { source?: unknown; digest?: unknown; deferred?: unknown } } | null;
    try {
      d = JSON.parse(e.dataDescription) as typeof d;
    } catch {
      continue;
    }
    if (!d || typeof d !== 'object' || d.role !== UPSTREAM_ROLE) continue;
    const source = decimalId(d.upstream?.source);
    const digest = d.upstream?.digest;
    if (source === undefined || typeof digest !== 'string' || !HASH32.test(digest)) return null;
    const left = d.upstream?.deferred;
    const deferred = typeof left === 'number' && Number.isSafeInteger(left) && left > 0 ? left : 0;
    return { source, digest: digest.toLowerCase() as Hash, deferred };
  }
  return null;
}

/**
 * A clone's upstream as the chain shows it ({@link AgentApi.upstreamOf}):
 *
 *   - `sourceAgentId`: the clone's recorded source; null when the agent is
 *     not a clone or the environment has no CloneGate;
 *   - `mergeAllowed`: CloneGate's verdict for the clone's current owner;
 *     null on a gate older than 1.2.0, which cannot tell;
 *   - `sourceDigest`: the digest of the source's current iData (a clone only);
 *   - `mergedDigest`: the digest of the source version the clone merged last;
 *     null when it never merged from this source;
 *   - `hasUpdate`: the source has a version the clone has not merged: its
 *     current digest differs from the one last merged, or, for a clone that
 *     never merged, from its own iData at its mint (the source's at clone
 *     time); null when that cannot be read (an RPC without chain history);
 *   - `deferred`: how many units the last merge from this source left for
 *     the owner (the clone kept its own version; `/merge` brings them back);
 *     0 when none, or when it never merged from this source.
 */
export interface UpstreamInfo {
  sourceAgentId: bigint | null;
  mergeAllowed: boolean | null;
  sourceDigest?: Hash;
  mergedDigest: Hash | null;
  hasUpdate: boolean | null;
  deferred: number;
}

/**
 * The earliest block in [0, head] at which `exists` holds, by binary search:
 * false before the token's mint block and true from it on (sealed's
 * merge.FindMintBlock). The token must exist at head.
 */
export async function findMintBlock(head: bigint, exists: (block: bigint) => Promise<boolean>): Promise<bigint> {
  if (!(await exists(head))) throw new Error(`the token does not exist at block ${head}`);
  let lo = 0n;
  let hi = head;
  while (lo < hi) {
    const mid = lo + (hi - lo) / 2n;
    if (await exists(mid)) hi = mid;
    else lo = mid + 1n;
  }
  return hi;
}
