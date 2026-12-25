/**
 * @file AgentClient.ts
 * @description Discovery-driven handle for interacting with a running agent.
 *
 * `authenticate()` / `connect()` return an {@link AgentClient}: a handle bound
 * to an agent's base URL plus the agent's own declaration of what it exposes
 * (the `services` and `routes` arrays from its signed `/hello`). It knows
 * nothing framework-specific — it decides how to attach the credential and
 * which affordances (`chat`/`chatStream`) to offer purely from what the agent
 * declared. Adding a framework, or an endpoint, needs no SDK change.
 *
 * The same handle serves both callers, the difference being only the token:
 *   - owner (with a signer) → the owner token is minted on demand → `chat`/
 *     `chatStream` available;
 *   - third party (no signer) → no token → calls the agent's public `/api/*`
 *     services via `fetch`/`fetchWithProof` and captures the proof.
 */

import { proofFromResponse, requestBytesOf, normalizedMethod, type TaskExchange } from './ServeSession';
import type { ServeProof } from './types';

/** What a task id the agent returns must look like to be handed out. */
const TASK_ID = /^[A-Za-z0-9_.:-]{1,128}$/;

/**
 * Text from the agent (an activity label, an error it sent) made one plain
 * line for display: escape sequences, control characters and bidi controls
 * removed, so a program that prints it cannot have its terminal restyled.
 */
export function plainText(s: string): string {
  return s
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u009b[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b\u009c]*(?:\u0007|\u001b\\|\u009c)?/g, '')
    .replace(/\u001b[PX^_][^\u001b\u009c]*(?:\u001b\\|\u009c)?/g, '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '');
}

/** The tool fields of a live `response.activity` event ({@link AgentActivityDetail}), or undefined. */
export function activityDetail(ev: unknown): AgentActivityDetail | undefined {
  if (!ev || typeof ev !== 'object') return undefined;
  const e = ev as Record<string, unknown>;
  // A result keeps its line breaks (each line cleaned); arguments are one line.
  const text = (v: unknown, lines = false): AgentStepText | undefined => {
    if (!v || typeof v !== 'object') return undefined;
    const t = v as { text?: unknown; chars?: unknown; truncated?: unknown };
    if (typeof t.text !== 'string') return undefined;
    const clean = lines ? t.text.replace(/\r\n?/g, '\n').split('\n').map(plainText).join('\n') : plainText(t.text);
    return { text: clean, chars: typeof t.chars === 'number' ? t.chars : t.text.length, ...(t.truncated === true ? { truncated: true as const } : {}) };
  };
  const d: AgentActivityDetail = {};
  if (typeof e.tool === 'string') d.tool = plainText(e.tool);
  if (typeof e.call_id === 'string') d.callId = plainText(e.call_id);
  const args = text(e.arguments);
  if (args) d.arguments = args;
  const r = text(e.result, true);
  if (r) d.result = { ...r, is_error: (e.result as { is_error?: unknown }).is_error === true };
  return Object.keys(d).length ? d : undefined;
}

/**
 * One agent-registered service, as listed in `/hello`'s `services` array.
 * These are exact `/api/*` paths the agent's own code serves; they are not
 * gated by the owner token.
 */
export interface AgentServiceEntry {
  path: string;
  method: string;
  description?: string;
  input_example?: string;
  /** Hosted program lifecycle state; stopped entries remain available for release audit. */
  state?: string;
  /**
   * Protocol the consumer should speak. `"mcp"` = an MCP server endpoint:
   * the backend implements the MCP streamable-HTTP protocol (JSON-RPC over
   * POST), so an MCP-capable client can mount `<base><path>` as an MCP
   * server and this agent's tools become the client's tools. Responses
   * carry `X-Agent-Proof` like every agent service (when the runtime has a
   * serve-proof validator configured) — that proof is what makes it a
   * *trust-attributable* MCP server (see {@link mcpServices}).
   */
  transport?: 'mcp';
}

/**
 * The agent's MCP-mountable service endpoints — the `/hello` entries marked
 * `transport: "mcp"`. This is the consumption half of trusted-MCP serving:
 *
 * ```ts
 * const { hello, verification } = await ag.agent.sayHi(agentUrl);
 * // hello.services carries transport: "mcp" on MCP endpoints — sayHi
 * // verified the /hello proof's signer against the on-chain agentSeal.
 * const client = await ag.agent.client(agentUrl);            // public handle
 * const mcp = mcpServices(client);                           // → [{ path: "/api/mcp", … }]
 * // Mount `${client.base}${mcp[0].path}` as a streamable-HTTP MCP server in
 * // any MCP client.
 * ```
 *
 * Per-exchange verification — binding the proof to THIS body, not just the
 * signer. `verifyProof` alone is signer attribution; with the exchange it
 * also checks that the proof's taskHash equals
 * keccak(method ‖ uri ‖ keccak(reqBody) ‖ keccak(respBody) ‖ status)
 * recomputed from YOUR bytes (`taskMatches` in the verdict, required for
 * `ok`). The pieces:
 *
 * ```ts
 * const { response, proof, task } = await client.fetchWithProof(mcp[0].path, {
 *   method: 'POST', headers: { 'content-type': 'application/json' },
 *   body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
 * });
 * await response.text();                       // your own read still works
 * const v = await session.verifyProof(proof!, { task: task! });
 * // v.ok && v.taskMatches → THIS response came from the attested runtime.
 * // (task === null → ok: false, fail closed: the exchange wasn't recorded.)
 * ```
 * `task` is recorded from the actual bytes (response read via clone()), so a
 * genuine proof replayed next to a swapped body fails (`taskMatches: false`).
 * For hand-rolled fetches, pass the `TaskExchange` you captured (method, url,
 * requestBytes, responseBytes, status) — `verifyProof` derives and tries
 * every URI candidate from it. (`taskRevealOf()` returns an array; its
 * element 0 can name the wrong URI form for a trailing-`?` URL.)
 *
 * Note the proxy pins one HTTP method per path, so an MCP route is POST-only:
 * a stateless MCP server (each JSON-RPC request answered in one response,
 * no server-initiated pushes) is the supported shape — and because the proxy
 * buffers the whole response before signing, progress notifications and
 * server→client requests (sampling, elicitation) inside a POST stream are
 * not supported; keep tool calls short and return one JSON response.
 *
 * Two environment notes for generic MCP clients: (1) the proof envelope's
 * `submitter` comes from the `X-Client-Address` request header — generic
 * MCP clients don't send one, so proofs come back with submitter 0x0 and
 * cannot be redeemed in protocols that require a real submitter; set the
 * header through your MCP client's custom-headers option if you need it.
 * (2) browser MCP clients only get to read `X-Agent-Proof` (the only
 * CORS-exposed header) and an OPTIONS preflight to the service path 405s —
 * use a non-browser client for verified MCP.
 */
export function mcpServices(client: Pick<AgentClient, 'services'>): AgentServiceEntry[] {
  return client.services.filter((s) => s.transport === 'mcp' && (!s.state || s.state === 'running'));
}

/**
 * One framework-declared route, as listed in `/hello`'s `routes` array. A
 * route claims a path prefix (e.g. `/` for a dashboard, `/v1/` for a chat
 * API) and declares how a client should present the owner token (`auth`) and
 * whether responses on it carry a serve-proof (`signed`).
 */
export interface AgentRoute {
  prefix: string;
  /** discovery hint, e.g. "dashboard" | "chat" */
  kind?: string;
  /** how to present the token: "bearer" | "none" */
  auth?: string;
  signed: boolean;
  description?: string;
}

export interface ChatMessage {
  role: string;
  content: string;
}

/**
 * An image sent with a message (`images` on {@link AgentClient.chat} /
 * {@link AgentClient.chatStream}): PNG, JPEG, WebP or GIF, its bytes in
 * base64. 0g-harness takes at most 8 per message, 10 MiB each and 32 MiB
 * together; other frameworks may ignore or refuse them.
 */
export interface ChatImage {
  mediaType: 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif';
  data: string;
  /** Its file name on the owner's side (`flag test.png`). Sent as the part's
   *  `filename` only to an agent that says it reads one (0g-harness
   *  `GET /v1/harness` → `features.image_names`): a model that cannot view
   *  images gets the file under this name in `~/inbox`. */
  name?: string;
}

/**
 * What the agent's runtime says about a message it took (`onNotice`,
 * 0g-harness): the owner's model cannot view images, so the images were saved
 * as files in the agent's file inbox `~/inbox` instead; or the turn left files new or
 * changed in the agent's `~/outbox`, for the owner to download
 * ({@link AgentClient.downloadFile}).
 */
export interface ChatNotice {
  imagesSavedAsFiles?: string[];
  /** Names of files in the outbox (`downloadFile('outbox', name)`). */
  outboxFiles?: string[];
  /** What the turn asked for and did not get, by request field, with the reason (0g-harness `harness.ignored`, e.g. `reasoning_effort`). */
  ignored?: Record<string, string>;
}

/** A file the owner can download ({@link AgentClient.listFiles}). */
export interface AgentFile {
  name: string;
  bytes: number;
  /** ISO 8601. */
  mtime: string;
  /** Hex; given for files up to 4 MiB. */
  sha256?: string;
}

/** Where a download comes from: what the agent handed over, or what the owner uploaded. */
export type AgentFileDir = 'outbox' | 'inbox';

/** A file the owner sent ({@link AgentClient.uploadFile}): where it landed. */
export interface UploadedFile {
  /** Absolute path in the agent's container (in its file inbox, `~/inbox`). */
  path: string;
  bytes: number;
}

/** What {@link AgentClient.steer} did with the owner's text. */
export interface SteerResult {
  /** true: read in the running owner turn `turn`, before its next model
   *  call. false: no owner turn was running, so it is an ordinary turn,
   *  `queued` (follow it like any response); `reason` says why. */
  merged: boolean;
  /** The steered message's id, for {@link AgentClient.steerState} (merged only). */
  id?: string;
  turn?: string;
  queued?: string;
  reason?: string;
}

/** One of the owner's sessions on 0g-harness (zgh-style; {@link AgentClient.sessions}). */
export interface AgentSession {
  id: string;
  object?: 'session';
  /** owner: the default `owner-chat`; session: one the owner opened; task: a task's session. */
  kind: 'owner' | 'session' | 'task';
  title: string;
  /** running: a turn is open. idle: loaded. stored: unloaded, resumes on its next prompt. */
  state: 'running' | 'idle' | 'stored';
  created_at: number;
  updated_at: number;
  forked_from?: string;
}

/** One message of a session's conversation ({@link AgentClient.sessionMessages}). */
export interface AgentSessionMessage {
  /** Its place in the session's log: page back with `before`. */
  seq: number;
  /** user: a message the owner wrote; assistant: a turn's answer (the last text it wrote; with `tools`, every text it wrote); tool: one of its tool calls (with `tools`). */
  role: 'user' | 'assistant' | 'tool';
  /** When it was written, unix seconds. */
  at?: number;
  turn?: number;
  /** Its text, control characters removed (line breaks kept), cut at `maxChars`; '' for a tool call. */
  text: string;
  /** The whole text's length; `truncated` when `text` is cut. */
  chars: number;
  truncated?: boolean;
  /** Images the owner's message carried. */
  images?: number;
  /** A tool call: the tool, its arguments as the agent wrote them, and what came back (none yet: no `result`); each cut short. */
  tool?: string;
  arguments?: AgentStepText;
  result?: AgentStepText & { is_error: boolean };
}

/** A page of a session's conversation, oldest first ({@link AgentClient.sessionMessages}). */
export interface AgentSessionMessages {
  session: string;
  data: AgentSessionMessage[];
  /** Older messages exist: ask again with `before` = the first one's `seq`. */
  has_more: boolean;
}

/** What {@link AgentClient.promptSession} did with a message. */
export interface SessionPromptResult {
  /** false: the message is the session's next turn, record `id` (follow it
   *  with {@link AgentClient.followTask}). true (mode steer): read in the
   *  running turn `turn`, before its next model call; `id` is the steer's id. */
  merged: boolean;
  id: string;
  session?: string;
  turn?: string;
  /** Why a steer was queued instead (no turn running). */
  reason?: string;
}

/** A task's state on 0g-harness (zgh's task model; {@link AgentClient.getTask}). */
export type HarnessTaskState = 'queued' | 'working' | 'idle' | 'needs-input' | 'done' | 'failed' | 'archived';

/**
 * One outcome record a task's agent made: `raise_question` and
 * `request_action` end in `needs-input` and close when the owner answers;
 * `report_complete` ends in `done` and closes when the next run starts.
 * `arguments` is the agent's own text: clean it before printing it.
 */
export interface HarnessTaskRecord {
  id: number;
  run: number;
  tool: string;
  ends_in: 'needs-input' | 'done';
  closes_on: 'answer' | 'next-run';
  arguments: Record<string, unknown>;
  at: number;
  state: 'open' | 'closed';
  closed?: { how: string; at: number };
  files?: Array<{ name: string; bytes: number }>;
}

export interface HarnessTaskPlan {
  entries: Array<{ content: string; status: 'pending' | 'in_progress' | 'completed' | string }>;
  updated_at?: number;
}

/** What the task feed carries of a task ({@link AgentClient.taskFeed}). */
export interface HarnessTaskSummary {
  id: string;
  state: HarnessTaskState;
  /** For `failed`: `error` (the last turn failed, or the watchdog stopped the run) or `interrupted` (a restart). */
  reason: string | null;
  /** The latest run's records. */
  outcome: HarnessTaskRecord[];
  /** Put away by the owner's client: looked at and out of its list until the task runs again. */
  put_away?: boolean;
  /** The done record that sealed a working run, else null. */
  sealed: number | null;
  /** The records still open. */
  records: HarnessTaskRecord[];
  runs: { count: number; last?: { started_at: number; ended_at?: number; end?: string; error?: string; records: number } };
  plan?: HarnessTaskPlan;
  updated_at: number;
  /** In the feed: what changed (`created`, `run-started`, `recorded`, `input`, `run-ended`, `cancelled`, `archived`). */
  change?: string;
}

/** A task on 0g-harness: a piece of work with its own session, workspace, state and outcome records. */
export interface HarnessTask extends HarnessTaskSummary {
  object?: 'task';
  title: string;
  prompt: string;
  workspace: { path: string };
  session_id: string;
  /** Inputs waiting for the next run. */
  pending: number;
  outcome_tools: string[];
  metadata: Record<string, unknown>;
  created_at: number;
  queued_at?: number;
}

/** What {@link AgentClient.createTask} takes. */
export interface CreateTaskOptions {
  prompt: string;
  /** `task-` and 1 to 63 lowercase letters, digits or `-`: makes the create idempotent. */
  id?: string;
  title?: string;
  /** An existing directory under the agent's home; default `~/tasks/<id>`. */
  workspace?: { dir: string };
  /** Added to the task agent's system prompt. */
  instructions?: string;
  /** true (all built-ins, the default), false (none), or built-in names. */
  outcome_tools?: boolean | string[];
  metadata?: Record<string, unknown>;
  images?: ChatImage[];
}

/** What {@link AgentClient.taskInput} did with the input. */
export interface TaskInputResult extends HarnessTask {
  /** current-run: steered into the running turn (`steer` is its id), or the run's next turn.
   *  next-run: the run is sealed by a done record. queued: it starts or waits for a run. */
  delivery: 'current-run' | 'next-run' | 'queued';
  steer?: string;
  images_saved_as_files?: string[];
}

/** One event of {@link AgentClient.taskFeed}: a task's state, or `ready` once every task was sent. */
export type HarnessTaskFeedEvent = { type: 'task'; task: HarnessTaskSummary } | { type: 'ready' };

/** What became of a steered text ({@link AgentClient.steerState}). */
export interface SteerState {
  id: string;
  /** pending: not read yet. merged: read in `turn`. turn: the turn it was
   *  meant for ended first, so it opened `turn`, an owner turn of its own.
   *  dropped: an interrupt, or a cancel of its turn, came first (a cancel
   *  drops them from 0g-harness #12 on; an older one leaves them pending and
   *  gives them to the next turn). */
  state: 'pending' | 'merged' | 'turn' | 'dropped';
  turn: string;
  /** The text as sent (0g-harness #12 on). */
  text?: string;
}

/**
 * Snapshot of one long-running task (a "response" in OpenAI Responses API
 * terms) on the agent. Returned by {@link AgentClient.task} /
 * {@link AgentClient.cancelTask}.
 */
export interface AgentTask {
  id: string;
  status: 'queued' | 'in_progress' | 'completed' | 'failed' | 'cancelled';
  /** Assistant text produced so far (full text once completed). */
  output_text: string;
  error?: { message: string };
  /** Runtime notices about the message that opened it (0g-harness). */
  harness?: { images_saved_as_files?: string[]; outbox_files?: string[]; ignored?: Record<string, unknown> };
}

export interface ChatCompletion {
  choices: Array<{ message: { role: string; content: string } }>;
  [k: string]: unknown;
}

/**
 * One thing that runs or ran on the agent, as its activity list shows it
 * ({@link AgentClient.activities}): a turn of its conversation, a background
 * command, or a subagent. `actor` says who does the work, `trigger` who asked
 * for it. ("Task" is kept for zgh-style tasks: a unit of work with its own
 * session, state and outcome.)
 */
/**
 * What a tool call or result in a live `response.activity` event carries
 * beside its label (0g-harness `features.steps`): the tool and call id, and
 * the call's `arguments` or the result, in the same text shape as a step's
 * ({@link AgentStepText}; cut at 1000 and 500 characters). Text is
 * single-line ({@link plainText}). Absent elsewhere.
 */
export interface AgentActivityDetail {
  tool?: string;
  callId?: string;
  arguments?: AgentStepText;
  result?: AgentStepText & { is_error: boolean };
}

/** A text field of a step: at most `max_chars` characters of it, and its full length. */
export interface AgentStepText {
  text: string;
  chars: number;
  truncated?: true;
}

/** One tool call of a step. */
export interface AgentStepToolCall {
  call_id?: string;
  tool?: string;
  arguments: AgentStepText;
  result?: AgentStepText & { is_error: boolean };
  duration_ms?: number;
}

/** One model call of a turn and what followed it (0g-harness `GET /v1/activities/{id}/steps`). */
export interface AgentStep {
  step: number;
  /** Unix milliseconds. */
  started_at?: number;
  finished_at?: number;
  duration_ms?: number;
  /** `provider/model`. */
  model?: string;
  /** Token counts as the provider reported them: `input_tokens`, `output_tokens`, `cache_read_tokens`, … */
  usage?: Record<string, number>;
  text?: AgentStepText;
  reasoning_chars?: number;
  tool_calls: AgentStepToolCall[];
}

/** A turn's steps. `turn` is null for one that never started; `end` is its end reason once it ended. */
export interface AgentTurnSteps {
  object: 'steps';
  activity: string;
  session: string;
  turn: number | null;
  end?: { kind: string; [k: string]: unknown };
  steps: AgentStep[];
}

export type SkillProposalState = 'drafting' | 'pending' | 'applied' | 'rejected' | 'reverted' | 'no-change' | 'failed' | 'abandoned';

export interface SkillProposalSummary {
  id: string;
  state: SkillProposalState;
  task: string;
  auto: boolean;
  skills: Array<{ name: string; change: 'added' | 'changed' | 'removed'; trial?: string }>;
  basis: number;
  created_at: number;
  applied_at?: number;
  reverted_at?: number;
  reason?: string;
}

export interface SkillProposal extends Omit<SkillProposalSummary, 'basis'> {
  object: 'proposal';
  effect: string;
  diff: string;
  notes: string[];
  problems: string[];
  basis: Array<{ id: string; outcome?: string; skills?: string[]; lesson?: string; rating?: number }>;
}

/** Every turn of a task, with its steps (0g-harness `GET /v1/tasks/{id}/steps`). */
export interface HarnessTaskSteps {
  object: 'task.steps';
  task: string;
  session: string;
  turns: Array<{ turn: number; end?: { kind: string; [k: string]: unknown }; steps: AgentStep[] }>;
}

/** A background command's output from byte `from` (0g-harness `GET /v1/activities/{id}/output`), read without consuming it. */
export interface AgentCommandOutput {
  object: 'output';
  id: string;
  status: string;
  from: number;
  /** Where to read from next. */
  next: number;
  /** Older bytes were already dropped. */
  lossy?: true;
  text: string;
}

export interface AgentActivityInfo {
  /** A turn: `resp_…` (the id {@link AgentClient.task} and
   *  {@link AgentClient.followTask} take). A command: `bash-<hex>`. A
   *  subagent: its session id (a UUID). */
  id: string;
  type: 'turn' | 'command' | 'subagent';
  status: AgentTask['status'];
  /** Who does the work: `agent` (the main agent) or `subagent`. */
  actor: 'agent' | 'subagent';
  /** Who asked. A turn: `user` | `job` | `schedule` | `plugin`. A command or
   *  a subagent: `agent` (the main agent started it). */
  trigger: string;
  /** A turn: the session it ran in (`owner-chat`, another of the owner's, a task's). */
  session?: string;
  /** A command or subagent (0g-harness #12 on): the turn that started it,
   *  who asked for that turn (`user` for an owner turn) and its session. */
  parent_turn?: string;
  parent_trigger?: string;
  parent_session?: string;
  /** What the activity is: the prompt, the job notice, the reminder's text. */
  label: string;
  /** Unix seconds. */
  created_at: number;
  started_at?: number;
  finished_at?: number;
  error?: string;
  detail?: string;
  /** Notices that reached the agent while this turn ran, merged into it. */
  merged_notices?: string[];
  /** {@link AgentClient.activity} only: a turn's text, or a finished
   *  subagent's final answer. A command's output is never returned. */
  output_text?: string;
}

/** @deprecated Renamed {@link AgentActivityInfo}. */
export type AgentTaskInfo = AgentActivityInfo;

/** What stopping one activity did ({@link AgentClient.stopActivity}). */
export interface AgentActivityStop {
  id: string;
  outcome: 'cancelled' | 'already-finished' | 'not-running';
}

/** @deprecated Renamed {@link AgentActivityStop}. */
export type AgentTaskStop = AgentActivityStop;

/**
 * The words of a turn the agent opened itself (a background job finished, a
 * reminder came due), kept in the agent's inbox until the owner reads them.
 */
export interface AgentInboxMessage {
  /** Its position in the agent's cursor: ack through it with
   *  {@link AgentClient.ackInbox}. */
  seq: number;
  /** The turn's id. */
  id: string;
  /** What opened the turn: `job` | `schedule` | `plugin`. */
  trigger: string;
  /** The job notice, or the reminder's text. */
  label: string;
  status: AgentTask['status'];
  /** What the agent said in that turn. */
  text: string;
  error?: string;
  created_at: number;
  finished_at?: number;
}

/** One page of the inbox ({@link AgentClient.inbox}). */
export interface AgentInbox {
  data: AgentInboxMessage[];
  /** Messages after the read position. The position is the agent's, so every
   *  client sees the same count. */
  unread: number;
  read_through: number;
  /** The agent's cursor now: pass it to {@link AgentClient.events} as
   *  `after` and the feed misses nothing that happens after this read. */
  cursor: number;
}

/** A reminder the agent set for itself ({@link AgentClient.schedules}). */
export interface AgentSchedule {
  id: string;
  kind: 'after' | 'at' | 'every' | 'rrule';
  /** iCalendar rule and start date on current 0g-harness. */
  rrule?: string;
  /** The reminder's own text. */
  prompt: string;
  afterSeconds?: number;
  everySeconds?: number;
  /** When it comes due next (ISO 8601). */
  scheduledAt: string;
  /** Older runtimes report state; RRULE schedules report status. */
  state?: 'scheduled' | 'overdue';
  status?: string;
}

/**
 * One event of the agent's live feed ({@link AgentClient.events}). `data` is
 * the payload as the agent sent it (its `seq` and `time` included), by
 * `type`:
 *
 * | type | data |
 * |---|---|
 * | `turn.queued` / `turn.started` / `turn.completed` / `turn.failed` / `turn.cancelled` | an {@link AgentActivityInfo} (a turn) |
 * | `activity.updated` | an {@link AgentActivityInfo} (a command or a subagent); a runtime from before the rename sends it as `task.updated` |
 * | `inbox.message` | an {@link AgentInboxMessage} |
 * | `inbox.read` | `{ read_through }` |
 * | `schedule.changed` | `{ operation: "create" \| "delete" \| "dispatch", id }` |
 * | `reset` | `{ cursor, read_through }` |
 *
 * `reset` means the agent could not serve the position asked for (it is
 * older than the agent's in-memory window, or from before a `/clear`):
 * re-read the inbox, activities and schedules; the feed carries on from `cursor`.
 * A type this list does not name is passed through as it came.
 */
export interface AgentEvent {
  type: string;
  /** Its position in the agent's cursor. */
  seq: number;
  /** Agent clock, ms since the epoch. */
  time: number;
  data: Record<string, unknown>;
}

/**
 * A live handle to an agent. Always carries `base` and the declared
 * `services`/`routes`. Owner affordances (`chat`/`chatStream`) are
 * present only when this handle can authenticate — i.e. it was built with a
 * signer (the `ag` that made it holds an owner key) AND the agent declares the
 * matching route. Their tokens are managed internally: minted on first use and
 * re-minted automatically if the agent rotates them (e.g. after a `reset`), so
 * you never pass or refresh a token by hand. `fetch`/`fetchWithProof` work for
 * any path and never need a token for the public `/api/*` surface. `token`
 * reflects the currently-cached credential, if any.
 */
export interface AgentIdentity {
  readonly sealId: `0x${string}`;
  readonly agentSeal: `0x${string}`;
}

export interface AgentClient {
  readonly token?: string;
  readonly base: string;
  readonly identity?: AgentIdentity;
  readonly services: AgentServiceEntry[];
  readonly routes: AgentRoute[];
  /**
   * Fetch a path on the agent. `path` is relative to the agent base (leading
   * slash optional). If the longest-prefix route match declares
   * `auth: "bearer"` and this handle holds a token, an
   * `Authorization: Bearer <token>` header is added (unless the caller already
   * set one).
   */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /**
   * Like {@link fetch}, but also reads the response's `X-Agent-Proof` (a
   * TEE-signed serve-proof) when present. This is the primary way a third
   * party calls one of the agent's `/api/*` services and captures the proof to
   * verify or submit as on-chain feedback. `proof` is null when the response
   * carries none (e.g. the unsigned owner↔agent chat route).
   */
  fetchWithProof(path: string, init?: RequestInit): Promise<{
    response: Response;
    proof: ServeProof | null;
    /** The exchange that was actually sent/received, for per-exchange
     *  verification: `session.verifyProof(proof, { task })` then binds the
     *  proof to THIS response's bytes (taskMatches), not just to the signer.
     *  The response body is read via clone(), so `response.json()` etc. still
     *  work. null when the request could not be recorded. */
    task: TaskExchange | null;
  }>;
  /**
   * Present only if the agent declares a `kind: "chat"` route and this handle
   * holds the owner token. POSTs an OpenAI-shaped chat request to
   * `<prefix>chat/completions` and returns the full reply. Streams under the
   * hood so a long reasoning turn doesn't hit an idle-timeout hop in front of
   * the agent; the completion is reassembled before returning, so the shape is
   * a plain {@link ChatCompletion}.
   */
  chat?(messages: ChatMessage[], opts?: {
    model?: string;
    signal?: AbortSignal;
    /** Images sent with the last user message (see {@link ChatImage}). */
    images?: ChatImage[];
    /** The runtime's notices about this message (see {@link ChatNotice}). */
    onNotice?: (notice: ChatNotice) => void;
  }): Promise<ChatCompletion>;
  /**
   * Like {@link chat}, but yields each content delta as it is generated — for
   * a live-typing UI. Present under the same conditions as `chat`.
   *
   *   for await (const delta of client.chatStream(msgs)) process.stdout.write(delta);
   *
   * Pass `signal` to interrupt a turn in flight: aborting tears down the HTTP
   * connection, which is the OpenAI-conventional cancel signal — the runtime
   * side stops the turn where the framework supports cancellation (0g-harness
   * does).
   * The generator then throws the abort error (`err.name === "AbortError"`).
   */
  chatStream?(messages: ChatMessage[], opts?: {
    model?: string;
    signal?: AbortSignal;
    /** Images sent with the last user message (see {@link ChatImage}). */
    images?: ChatImage[];
    /** The runtime's notices about this message (see {@link ChatNotice}). */
    onNotice?: (notice: ChatNotice) => void;
    /** Tool-activity progress, when the agent's bridge streams it (SSE
     *  ": activity tool/call <name>" comments — 0g-harness does). Labels like
     *  "tool/call bash", "tool/result", "turn/end". Advisory: absence just
     *  means the bridge doesn't narrate. */
    onActivity?: (label: string, detail?: AgentActivityDetail) => void;
    /** Per-message reasoning-effort override for thinking models. The prime
     *  bridge honors it, and 0g-harness 0.2.1 or later (`features()` lists
     *  `turn_effort`) runs that turn at it and the next at
     *  the saved level; other frameworks ignore it (their level is the
     *  settings document's `thinking`). LEGACY(framework-migration): the prime
     *  bridge and the other frameworks. */
    thinking?: 'low' | 'high' | 'max';
    /** Fires once with the server-side task id, as soon as the agent assigns
     *  one. Only on the responses transport (see {@link AgentClient.task}):
     *  save it and you can re-attach to this turn after a process restart via
     *  {@link AgentClient.followTask}, or stop it via
     *  {@link AgentClient.cancelTask}. */
    onTask?: (id: string) => void;
  }): AsyncGenerator<string>;
  /**
   * Poll one task's snapshot (status + text so far). Present only when the
   * agent declares a `kind: "responses"` route — the long-task surface where
   * a turn is owned by a server-side id rather than an HTTP connection, so it
   * survives dropped connections and proxy request-duration caps. On such
   * agents `chat`/`chatStream` already ride this transport transparently
   * (auto-resuming when the connection drops); these methods are for
   * re-attaching later or from elsewhere.
   */
  task?(id: string): Promise<AgentTask>;
  /**
   * Re-attach to a running (or finished) task and stream its remaining
   * output. `startingAfter` is the last event sequence number already seen
   * (0 = from the beginning — the agent replays buffered events first, then
   * follows live). Ends when the task completes; throws if it failed.
   * Present under the same conditions as {@link task}.
   */
  followTask?(id: string, opts?: {
    startingAfter?: number;
    signal?: AbortSignal;
    onActivity?: (label: string, detail?: AgentActivityDetail) => void;
    /** The harness's notices on the finished turn (files, what it ignored). */
    onNotice?: (notice: ChatNotice) => void;
  }): AsyncGenerator<string>;
  /**
   * Stop one task by id — the responses-transport form of {@link interrupt}.
   * Already-executed actions are not rolled back. Present under the same
   * conditions as {@link task}.
   */
  cancelTask?(id: string): Promise<AgentTask>;
  /**
   * Stop the agent's CURRENT task — whoever started it. Esc semantics: the
   * turn stops issuing new tool calls / output; already-executed actions are
   * NOT rolled back. Also the cure for orphaned turns (a turn whose
   * originating connection died keeps running server-side; only this — or a
   * full /reset — stops it). Present under the same conditions as `chat`.
   * `aborted: false` + note means the agent image predates the endpoint.
   */
  interrupt?(): Promise<{ aborted: boolean; note?: string }>;
  /**
   * What the agent's runtime says it serves: 0g-harness `GET /v1/harness` →
   * `features` (`turn_effort`: a message's `thinking` level runs that turn at
   * it, with no settings write and no restart; `steps`: the steps and output
   * routes and live tool details; `image_names`, `tasks`, …). Asked once per
   * handle and kept; `refresh: true` asks again (after a settings change or a
   * harness restart, which can change them). Null where the runtime has no
   * such route (other frameworks). A client turns a feature on only when it
   * is listed `true`.
   */
  features?(opts?: { refresh?: boolean }): Promise<Record<string, unknown> | null>;
  /**
   * Present only when this handle holds the owner key: fetch the agent's own
   * process log (the framework subprocess stdout/stderr the runtime serves at
   * `/log/agent`). Owner-private — each call signs a fresh `0GSealLog` owner
   * message bound to this agent's URL (audience-bound, see issue #62), so unlike
   * `chat` it needs the wallet, not just a token. Returns the log as text; pass
   * `tail` to keep only the last N lines.
   */
  logs?(opts?: { tail?: number }): Promise<string>;
  /**
   * Read the agent's inbox: the words of turns the agent opened itself (a
   * background job finished, a reminder came due), oldest first. Without
   * `after`, the messages after the read position; `after: 0` returns all of
   * them. Present only when the agent declares a `kind: "inbox"` route and
   * this handle holds the owner token.
   */
  inbox?(opts?: { after?: number; limit?: number }): Promise<AgentInbox>;
  /** Move the inbox read position forward to `through` (it never moves
   *  back). Present under the same conditions as {@link inbox}. */
  ackInbox?(through: number): Promise<{ read_through: number; unread: number }>;
  /**
   * Follow the agent's live feed: turn, task, inbox and schedule changes, as
   * they happen. Runs until `signal` aborts: a dropped or silent connection
   * is reopened from the last event seen, so nothing is lost or repeated. Pass
   * `after` (e.g. {@link AgentInbox.cursor}) to start from a known position;
   * without it the feed starts at the agent's current one. Throws only on an
   * answer that retrying cannot change (an HTTP 4xx). Present only when the
   * agent declares a `kind: "events"` route and this handle holds the owner
   * token.
   */
  events?(opts?: { after?: number; signal?: AbortSignal }): AsyncGenerator<AgentEvent>;
  /**
   * Everything running or that has run on the agent, newest first: turns,
   * background commands and subagents, with who does each (`actor`) and who
   * asked (`trigger`). `status` filters: `"active"` (queued or running) or one
   * status name. Present only when the agent declares a `kind: "activities"`
   * route (or, on a runtime from before the rename, `kind: "tasks"`) and this
   * handle holds the owner token. Reads `/v1/activities`, and the deprecated
   * `/v1/tasks` when an older harness answers 404 there.
   */
  activities?(opts?: { status?: string; limit?: number }): Promise<AgentActivityInfo[]>;
  /** One activity of {@link activities}, by id, with its `output_text` where
   *  there is one. Present under the same conditions as {@link activities}. */
  activity?(id: string): Promise<AgentActivityInfo>;
  /**
   * A turn's steps: each model call (model, token usage, time, text) and each
   * tool call with its arguments and result, from the session's log
   * (0g-harness `features.steps`). Text fields hold at most `maxChars`
   * characters (default 2000, at most 65536). Present with `activities`; an
   * older harness answers 404.
   */
  activitySteps?(id: string, opts?: { maxChars?: number }): Promise<AgentTurnSteps>;
  /**
   * A background command's output from byte `from` (default 0), read without
   * taking it from the agent. `next` in the answer is where to read on from.
   */
  activityOutput?(id: string, opts?: { from?: number }): Promise<AgentCommandOutput>;
  /**
   * Stop one activity of {@link activities}: a turn is cancelled (a queued
   * one never starts), a command or subagent is killed. Already-executed
   * actions are not rolled back. Present under the same conditions as
   * {@link activities}.
   */
  stopActivity?(id: string): Promise<AgentActivityStop>;
  /** Stop everything: queued turns first, then the running turn, then every
   *  running command and subagent. Present under the same conditions as
   *  {@link activities}. */
  stopAllActivities?(): Promise<AgentActivityStop[]>;
  /** @deprecated Renamed {@link activities}. */
  tasks?(opts?: { status?: string; limit?: number }): Promise<AgentActivityInfo[]>;
  /** @deprecated Renamed {@link activity}. */
  taskInfo?(id: string): Promise<AgentActivityInfo>;
  /** @deprecated Renamed {@link stopActivity}. */
  stopTask?(id: string): Promise<AgentActivityStop>;
  /** @deprecated Renamed {@link stopAllActivities}. */
  stopAllTasks?(): Promise<AgentActivityStop[]>;
  /**
   * The reminders the agent set for itself. `enabled: false` means the
   * agent's reminders are switched off. Present only when the agent declares
   * a `kind: "schedules"` route and this handle holds the owner token.
   */
  schedules?(): Promise<{ enabled: boolean; data: AgentSchedule[] }>;
  /**
   * Send the agent a file: it lands in the agent's file inbox `~/inbox` (a new
   * name, never over an existing file; container-local, lost on a reset),
   * and the agent reads it with its own tools — tell it the returned path.
   * At most 25 MiB. Present only when the agent declares a `kind: "files"`
   * route (0g-harness) and this handle holds the owner token.
   */
  uploadFile?(name: string, data: Uint8Array): Promise<UploadedFile>;
  /**
   * The owner's word for the turn already running: the agent reads it before
   * that turn's next model call — when the current model answer or tool call
   * finishes, not in the middle of a long command. With no owner turn
   * running it is queued as an ordinary turn (`merged: false`). Present only
   * when the agent declares a `kind: "steer"` route (0g-harness) and this
   * handle holds the owner token.
   */
  steer?(text: string): Promise<SteerResult>;
  /**
   * The owner's sessions, most recently used first (0g-harness, kind
   * `sessions`): `owner-chat` (the default, behind chat/Responses) and the
   * ones the owner opened. Each is its own conversation; all share the
   * agent's persona, skills, memory and credentials.
   */
  sessions?(): Promise<AgentSession[]>;
  /** One session. Present with {@link sessions}. */
  session?(id: string): Promise<AgentSession>;
  /**
   * Open a session: fresh, or a `fork` of another session's history (its
   * first `at` events when given). `resume` loads an existing one instead.
   * Present with {@link sessions}.
   */
  createSession?(opts?: { title?: string; fork?: string; at?: number; resume?: string }): Promise<AgentSession>;
  /**
   * Send a session a message: its next turn (`mode: 'next'`, the default),
   * or a steer into its running turn (`'steer'`). Present with {@link sessions}.
   */
  promptSession?(id: string, text: string, opts?: { mode?: 'next' | 'steer'; thinking?: 'low' | 'high' | 'max' }): Promise<SessionPromptResult>;
  /** Stop a session's running turn. Present with {@link sessions}. */
  cancelSession?(id: string): Promise<{ cancelled: string | null; session: string }>;
  /**
   * A session's conversation so far, from its log on the agent's disk: what
   * the owner wrote and each turn's answer, oldest first: the newest `limit`
   * (20 by default, at most 200), before seq `before` when given, each text
   * cut at `maxChars` (4000 by default). The harness's own notes and the
   * turns the agent opened itself are not in it. With `tools`, the turns'
   * tool calls are in it too, each where it was made (role `tool`: its
   * arguments and result cut short, as a live activity event has them), and
   * every text the agent wrote between them (an older 0g-harness leaves
   * them out). `null` from a runtime without the route (0g-harness before
   * session messages). Present with {@link sessions}.
   */
  sessionMessages?(id: string, opts?: { limit?: number; before?: number; maxChars?: number; tools?: boolean }): Promise<AgentSessionMessages | null>;
  /**
   * Hand the agent a task (0g-harness, zgh's task model): it runs in a
   * session and workspace of its own and ends each run with an outcome
   * record. With an `id` already taken, the existing task comes back with
   * `created: false`. Present only when the agent declares the `tasks` and
   * `task-feed` kinds and this handle holds the owner token.
   */
  createTask?(opts: CreateTaskOptions): Promise<{ task: HarnessTask; created: boolean; imagesSavedAsFiles?: string[] }>;
  /** Tasks, newest first; `state` and `metadata` filter. Present with {@link createTask}. */
  listTasks?(opts?: { state?: HarnessTaskState | HarnessTaskState[]; metadata?: Record<string, string>; limit?: number }): Promise<HarnessTask[]>;
  /** One task. Present with {@link createTask}. */
  getTask?(id: string): Promise<HarnessTask>;
  /** Every turn of a task with its steps (as {@link activitySteps}). */
  taskSteps?(id: string, opts?: { maxChars?: number }): Promise<HarnessTaskSteps>;
  /**
   * Input for a task: to a resting task it starts a run; to a working one
   * `mode: 'steer'` (the default) reaches the running turn and `'next'` is
   * the run's next turn (the next run's once a done record sealed it). It
   * answers the task's open questions. Present with {@link createTask}.
   */
  taskInput?(id: string, text: string, opts?: { mode?: 'steer' | 'next'; images?: ChatImage[] }): Promise<TaskInputResult>;
  /** Stop a task's run (or take it out of the queue); input waiting is dropped. Present with {@link createTask}. */
  cancelTaskRun?(id: string): Promise<HarnessTask>;
  /** Archive a task: stopped, records closed, agent disposed; its workspace stays and input reopens it. Present with {@link createTask}. */
  archiveTask?(id: string): Promise<HarnessTask>;
  /** Mark a resting task as looked at and put away; its state stays, and its next run takes the mark off. Present on harnesses that list it. */
  putAwayTask?(id: string): Promise<HarnessTask>;
  /**
   * Every task's changes: one `task` event per task not archived, then
   * `ready`, then one per change. One connection: it ends when the stream
   * does (reconnect and re-read on `ready`). Present with {@link createTask}.
   */
  taskFeed?(opts?: { signal?: AbortSignal }): AsyncGenerator<HarnessTaskFeedEvent>;
  listProposals?(): Promise<{ proposals: SkillProposalSummary[]; autoApply: boolean; staged: number }>;
  getProposal?(id: string): Promise<SkillProposal>;
  approveProposals?(ids: string[]): Promise<SkillProposal[]>;
  rejectProposal?(id: string): Promise<SkillProposal>;
  revertProposal?(id: string): Promise<SkillProposal>;
  /** What became of a text {@link steer} merged. Present with {@link steer}. */
  steerState?(id: string): Promise<SteerState>;
  /**
   * The files the owner can download, newest first: what the agent put in its
   * `~/outbox` (the default) or what the owner sent (`'inbox'`, the file inbox
   * `~/inbox` — not the message inbox, {@link AgentClient.inbox}). Both are
   * container-local and lost on a reset. Present only when the agent declares
   * a `kind: "files"` route (0g-harness) and this handle holds the owner token;
   * an agent whose runtime predates downloads answers with an error saying so.
   */
  listFiles?(dir?: AgentFileDir): Promise<AgentFile[]>;
  /** One file's bytes (at most 50 MiB). See {@link AgentClient.listFiles}. */
  downloadFile?(dir: AgentFileDir, name: string): Promise<Uint8Array>;
  /** Acknowledge the exact outbox bytes saved locally. Older runtimes retain the file. */
  acknowledgeFile?(name: string, sha256: string): Promise<'deleted' | 'missing' | 'changed' | 'unsupported'>;
  /**
   * Remove one file from the agent's outbox or file inbox (0g-harness
   * `DELETE /v1/files/{dir}/{name}`). `deleted`: it is gone; `missing`: there
   * was no such file; `unsupported`: this agent's runtime has no delete
   * route (an older image).
   */
  deleteFile?(dir: AgentFileDir, name: string): Promise<'deleted' | 'missing' | 'unsupported'>;
}

/** Longest-prefix match over declared routes, or undefined if none match. */
function matchRoute(routes: AgentRoute[], path: string): AgentRoute | undefined {
  let best: AgentRoute | undefined;
  for (const r of routes) {
    if (path.startsWith(r.prefix) && (!best || r.prefix.length > best.prefix.length)) {
      best = r;
    }
  }
  return best;
}

/**
 * Stream an OpenAI-compatible SSE `chat/completions` body, yielding each parsed
 * `data:` JSON chunk. Skips SSE comment/keepalive lines and the terminal
 * `data: [DONE]`; tolerant of frames split across network reads. The shared
 * core behind both `chat` (fold into one completion) and `chatStream` (map to
 * content deltas).
 */
async function* iterSseChunks(
  body: ReadableStream<Uint8Array>,
  onComment?: (text: string) => void,
): AsyncGenerator<Record<string, unknown>> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = '';

  try {

  function* parseFrame(frame: string): Generator<Record<string, unknown>> {
    // LEGACY(framework-migration): the hermes example; the task streams below use
    // named events too.
    // Named SSE events matter: hermes streams turn activity as
    // "event: hermes.tool.progress" frames on the same chat stream. Track the
    // event name within the frame and attach it to the parsed payload as
    // __sseEvent so chatStream can route it (unnamed frames = normal chunks).
    let eventName = '';
    for (const line of frame.split('\n')) {
      const t = line.replace(/^﻿/, '').trimStart();
      // SSE comments (":...") are invisible to the payload, but a caller may
      // want them: 0g-harness streams tool-activity progress as
      // ": activity <kind>" comments (keepalives pass through too — the
      // callback filters).
      if (t.startsWith(':') && onComment) onComment(t.slice(1).trim());
      if (t.startsWith('event:')) { eventName = t.slice(6).trim(); continue; }
      if (!t.startsWith('data:')) continue;
      const data = t.slice(5).trim();
      if (data === '' || data === '[DONE]') continue;
      try {
        const parsed = JSON.parse(data) as Record<string, unknown>;
        if (eventName) { (parsed as { __sseEvent?: string }).__sseEvent = eventName; eventName = ''; }
        yield parsed;
      } catch {
        // Non-JSON keepalive payload — ignore.
      }
    }
  }

  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let sep: number;
    // SSE events are delimited by a blank line ("\n\n"); "\r\n\r\n" tolerated.
    while ((sep = buf.search(/\r?\n\r?\n/)) !== -1) {
      const end = sep + (buf[sep] === '\r' ? 4 : 2);
      yield* parseFrame(buf.slice(0, sep));
      buf = buf.slice(end);
    }
  }
  if (buf.trim()) yield* parseFrame(buf); // flush a trailing frame with no blank line
  } finally {
    // A consumer that breaks or throws out of the loop (e.g. the responses
    // transport tearing down on a sequence gap) must not leave the HTTP
    // connection dangling until GC.
    try { await reader.cancel(); } catch { /* already closed */ }
  }
}

/**
 * The content fragment carried by one chunk: `choices[0].delta.content`, or
 * `reasoning_content` for a delta that carries only that (a reasoning model
 * streams its answer there), so a pure-reasoning reply isn't returned empty.
 */
function chunkDelta(chunk: Record<string, unknown>): { role?: string; content: string } {
  const choice = (chunk.choices as Array<Record<string, unknown>> | undefined)?.[0];
  const delta = choice?.delta as { role?: string; content?: string; reasoning_content?: string } | undefined;
  const content = typeof delta?.content === 'string' ? delta.content
                : typeof delta?.reasoning_content === 'string' ? delta.reasoning_content
                : '';
  return { role: delta?.role, content };
}

/** Fold an SSE chat stream into a single reassembled {@link ChatCompletion}. */
async function collectChatStream(body: ReadableStream<Uint8Array>, onComment?: (c: string) => void): Promise<ChatCompletion> {
  let content = '';
  let role = 'assistant';
  let last: Record<string, unknown> = {};
  for await (const chunk of iterSseChunks(body, onComment)) {
    last = chunk;
    const d = chunkDelta(chunk);
    if (d.role) role = d.role;
    content += d.content;
  }
  return { ...last, choices: [{ message: { role, content } }] } as ChatCompletion;
}

// Base64 without Node's Buffer, so the module runs in browsers too.
function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

const imageUrl = (im: ChatImage): string => `data:${im.mediaType};base64,${im.data}`;

/**
 * The messages with `images` on the last user message, in the request's own
 * shape: chat/completions `image_url` parts, or Responses `input_text` /
 * `input_image` parts. No images: the messages as they are.
 */
export function withImages(messages: ChatMessage[], images: ChatImage[] | undefined, shape: 'chat' | 'responses', names = false): unknown[] {
  if (!images?.length) return messages;
  let i = messages.length - 1;
  while (i >= 0 && messages[i].role !== 'user') i--;
  const text = i >= 0 ? messages[i].content : '';
  // `filename` only where the agent reads it (`names`): another runtime may refuse a field it does not know.
  const named = (im: ChatImage): { filename?: string } => (names && im.name ? { filename: im.name } : {});
  const content = shape === 'chat'
    ? [{ type: 'text', text }, ...images.map((im) => ({ type: 'image_url', image_url: { url: imageUrl(im) }, ...named(im) }))]
    : [{ type: 'input_text', text }, ...images.map((im) => ({ type: 'input_image', image_url: imageUrl(im), ...named(im) }))];
  const out: unknown[] = messages.slice();
  if (i >= 0) out[i] = { role: 'user', content };
  else out.push({ role: 'user', content });
  return out;
}

/** The notice an SSE comment carries (`: notice images_saved_as_files [...]`, `: notice outbox_files [...]`), if any. */
function noticeOf(comment: string): ChatNotice | undefined {
  const m = /^notice (images_saved_as_files|outbox_files) (\[.*\])$/.exec(comment);
  if (!m) return undefined;
  try {
    const items = JSON.parse(m[2]) as unknown;
    if (!Array.isArray(items) || !items.every((p) => typeof p === 'string')) return undefined;
    const clean = items.map((p) => plainText(p));
    return m[1] === 'outbox_files' ? { outboxFiles: clean } : { imagesSavedAsFiles: clean };
  } catch { /* not a notice */ }
  return undefined;
}

/** The notice a buffered reply or a Responses record carries in `harness`, if any. */
function harnessNotice(harness: AgentTask['harness'] | undefined): ChatNotice | undefined {
  if (!harness) return undefined;
  const n: ChatNotice = {};
  const strings = (v: unknown): string[] | undefined =>
    Array.isArray(v) && v.length && v.every((p) => typeof p === 'string') ? v.map((p) => plainText(p)) : undefined;
  const images = strings(harness.images_saved_as_files);
  const outbox = strings(harness.outbox_files);
  if (images) n.imagesSavedAsFiles = images;
  if (outbox) n.outboxFiles = outbox;
  const ignored = harness.ignored && typeof harness.ignored === 'object'
    ? Object.fromEntries(Object.entries(harness.ignored).filter(([, v]) => typeof v === 'string').map(([k, v]) => [plainText(k), plainText(v as string)]))
    : {};
  if (Object.keys(ignored).length) n.ignored = ignored;
  return Object.keys(n).length ? n : undefined;
}

/**
 * Build an {@link AgentClient} from a base URL, the agent's declared surface,
 * and (optionally) a way to authenticate:
 *   - `reauth` — mints a fresh owner token (sign + POST `/_seal/auth`). When
 *     present, the client can do owner ops; it mints the token lazily on first
 *     use and re-mints once on a 401 (the agent rotated it, e.g. after a reset).
 *   - `token` — a token to start from (optional; `reauth` still refreshes it).
 *   - `logAuth` — signs a fresh `0GSealLog` owner message (for `/log/agent`).
 *     Present only when the handle holds a wallet; gates `logs`.
 * With none, the client is public: only `fetch` / `fetchWithProof`, which
 * never attach a token (the `/api/*` surface isn't owner-gated). Owner ops
 * (`chat`/`chatStream`) are attached iff the agent declares the route
 * AND the client can authenticate — that presence is the capability signal.
 */
export function makeAgentClient(params: {
  base: string;
  services: AgentServiceEntry[];
  routes: AgentRoute[];
  token?: string;
  identity?: AgentIdentity;
  reauth?: () => Promise<string>;
  dropAuth?: () => void;
  logAuth?: () => Promise<{ message: string; signature: string; headers?: Record<string, string> }>;
  /** Address that will redeem serve-proofs from this handle's responses. Sent
   *  as X-Client-Address so the TEE binds each proof to this redeemer (front-run
   *  protection). Omit for anonymous calls (proofs come back unredeemable). */
  clientAddress?: string;
  /** Per-process client id for the agent's single-driver seat (occupancy.go):
   *  ride it on every request so a displaced window is told with a 409 the
   *  moment it next speaks. Absent = this client does not participate. */
  instanceId?: string;
  /** Stall threshold in ms for the responses transport: no bytes for this long
   *  and the follow stream is torn down and resumed by sequence number.
   *  Defaults to 90s (nine missed 10s keepalives). Exposed so tests can drive
   *  the recovery in milliseconds; tune only with a reason. */
  stallMs?: number;
}): AgentClient {
  const base = params.base.replace(/\/$/, '');
  const { services, routes, reauth, dropAuth, clientAddress, instanceId } = params;
  const canAuth = !!(reauth || params.token);

  let cached: string | undefined = params.token;
  let minting: Promise<string> | undefined;
  const ensureToken = async (): Promise<string | undefined> => {
    if (cached) return cached;
    if (!reauth) return undefined;
    minting ??= reauth().then(
      (token) => { cached = token; minting = undefined; return token; },
      (err) => { minting = undefined; throw err; },
    );
    return minting;
  };

  const doFetch = async (path: string, init?: RequestInit): Promise<Response> => {
    const rel = path.startsWith('/') ? path : `/${path}`;
    const route = matchRoute(routes, rel);
    const url = `${base}${rel}`;
    // Attach a bearer only for a bearer route, and never over a caller-set one.
    const needsBearer = route?.auth === 'bearer' && !new Headers(init?.headers).has('Authorization');

    const send = (tok?: string) => {
      const headers = new Headers(init?.headers);
      if (tok) headers.set('Authorization', `Bearer ${tok}`);
      // Bind serve-proofs from this response to the redeemer, unless the caller
      // set the header explicitly.
      if (clientAddress && !headers.has('X-Client-Address')) {
        headers.set('X-Client-Address', clientAddress);
      }
      if (instanceId && !headers.has('X-Client-Instance')) {
        headers.set('X-Client-Instance', instanceId);
      }
      return fetch(url, { ...init, headers });
    };

    let tok = needsBearer ? await ensureToken() : undefined;
    let res = await send(tok);
    if (res.status === 401 && needsBearer && reauth) {
      if (cached === tok) {
        cached = undefined;
        dropAuth?.();
      }
      res = await send(await ensureToken());
    }
    return res;
  };

  const client: AgentClient = {
    get token() { return cached; },
    base,
    ...(params.identity ? { identity: params.identity } : {}),
    services,
    routes,
    fetch: doFetch,
    async fetchWithProof(path, init) {
      const rel = path.startsWith('/') ? path : `/${path}`;
      const response = await doFetch(path, init);
      // Per-exchange verification needs the exact bytes that traveled — but
      // the body is read ONLY when the response carries X-Agent-Proof. A
      // signed response is always finite (the proxy buffers it whole to
      // compute the hash), so awaiting it cannot hang; an unsigned/streaming
      // response (SSE chat) is returned immediately with task = null —
      // awaiting its clone would block the caller's incremental reads.
      const proof = proofFromResponse(response);
      let task: TaskExchange | null = null;
      if (proof) {
        try {
          const reqBytes = requestBytesOf(init?.body);
          if (reqBytes !== null) {
            const cloned = response.clone();
            const respBytes = await cloned.arrayBuffer().then((b) => new Uint8Array(b));
            task = {
              method: normalizedMethod(init?.method),
              url: `${base}${rel}`,
              requestBytes: reqBytes,
              responseBytes: respBytes,
              status: response.status,
            };
          }
        } catch {
          task = null;
        }
      }
      return { response, proof, task };
    },
  };

  // stream:true so the reply flows as SSE — a reasoning turn can take minutes,
  // and a buffered reply sends no bytes until it finishes, so an idle-timeout
  // hop in front of the agent (e.g. a load balancer, ~60s) would cut it.
  // LEGACY(framework-migration): the openclaw selector this note describes.
  // The `model` field is the framework's own selector, NOT an LLM name — e.g.
  // openclaw requires "openclaw" (or "openclaw/<agentId>"); the LLM is fixed at
  // deploy. There's no framework-agnostic default (/hello doesn't declare it),
  // so omit the field when the caller doesn't set one rather than sending a
  // bogus value the framework rejects.
  const chatBody = async (messages: ChatMessage[], opts?: { model?: string; images?: ChatImage[] }) => {
    const sent = withImages(messages, opts?.images, 'chat', await imageNames(opts?.images));
    return JSON.stringify(opts?.model ? { model: opts.model, messages: sent, stream: true } : { messages: sent, stream: true });
  };

  // What the agent's runtime says it reads (0g-harness `GET /v1/harness`,
  // `features`), asked once; null where there is no such route.
  let featuresAsked: Promise<Record<string, unknown> | null> | null = null;
  const harnessFeatures = (opts?: { refresh?: boolean }): Promise<Record<string, unknown> | null> => {
    const r = routes.find((x) => x.kind === 'chat') ?? routes.find((x) => x.kind === 'responses');
    if (!r || !canAuth) return Promise.resolve(null);
    if (opts?.refresh) featuresAsked = null;
    const path = r.kind === 'chat' ? `${r.prefix.replace(/\/?$/, '/')}harness` : r.prefix.replace(/responses\/?$/, 'harness');
    featuresAsked ??= doFetch(path, { signal: AbortSignal.timeout(5000) })
      .then(async (res) => {
        if (res.status === 404) return null; // not a harness: it never will be
        if (!res.ok) throw new Error(`harness: HTTP ${res.status}`);
        const f = ((await res.json()) as { features?: unknown }).features;
        return f && typeof f === 'object' ? f as Record<string, unknown> : null;
      })
      .catch(() => { featuresAsked = null; return null; }); // asked again next time
    return featuresAsked;
  };
  client.features = harnessFeatures;
  /** Whether image parts carry their file name: only where the agent says it reads it. */
  const imageNames = async (images?: ChatImage[]): Promise<boolean> =>
    !!images?.some((im) => im.name) && (await harnessFeatures())?.image_names === true;

  const chat = routes.find((r) => r.kind === 'chat');
  if (chat && canAuth) {
    // OpenAI-compatible convention: completions sit at `<prefix>chat/completions`.
    const path = `${chat.prefix}chat/completions`;

    client.interrupt = async () => {
      // LEGACY(framework-migration): the prime, openclaw and hermes parts of this note.
      // 0g-harness and the prime bridge expose a real endpoint; call it. openclaw/hermes
      // serve /v1 themselves (404 here) and both stop the turn when the
      // client disconnects — LAB- and live-verified for openclaw (the run
      // ends stopReason=aborted the moment the stream drops; no
      // auto-continuation). Do NOT send a '/stop' chat message as a fallback:
      // openclaw's /v1 path treats it as a plain user message and burns a
      // full model turn on it (~10s), which is exactly what made the message
      // AFTER an Esc feel slow.
      try {
        const r = await doFetch(`${chat.prefix}interrupt`, { method: 'POST', signal: AbortSignal.timeout(10_000) });
        if (r.ok) {
          const j = (await r.json()) as { aborted?: boolean; note?: string };
          return { aborted: !!j.aborted, note: j.note };
        }
        // LEGACY(framework-migration): openclaw/hermes have no interrupt route.
        if (r.status === 404) return { aborted: false, note: 'no bridge endpoint — this framework stops its turn when the stream disconnects' };
        throw new Error(`interrupt: HTTP ${r.status}: ${plainText(await r.text())}`);
      } catch (e) {
        if ((e as Error).message.startsWith('interrupt:')) throw e;
        // LEGACY(framework-migration): the note describes openclaw/hermes; a 0g-harness
        // turn goes on after a disconnect.
        return { aborted: false, note: 'interrupt transport failed — this framework stops its turn when the stream disconnects' };
      }
    };

    client.chat = async (messages, opts) => {
      const r = await doFetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: await chatBody(messages, opts),
        signal: opts?.signal,
      });
      if (!r.ok) throw new Error(`chat: HTTP ${r.status}: ${plainText(await r.text())}`);
      const ct = r.headers.get('content-type') ?? '';
      if (!r.body || !ct.toLowerCase().includes('text/event-stream')) {
        const full = (await r.json()) as ChatCompletion & { harness?: AgentTask['harness'] };
        const n = harnessNotice(full.harness);
        if (n) opts?.onNotice?.(n);
        return full; // server didn't stream → plain JSON
      }
      return collectChatStream(r.body, opts?.onNotice ? (c) => { const n = noticeOf(c); if (n) opts.onNotice!(n); } : undefined);
    };

    client.chatStream = async function* (messages, opts) {
      const r = await doFetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: await chatBody(messages, opts),
        signal: opts?.signal,
      });
      if (!r.ok) throw new Error(`chat: HTTP ${r.status}: ${plainText(await r.text())}`);
      const ct = r.headers.get('content-type') ?? '';
      if (!r.body || !ct.toLowerCase().includes('text/event-stream')) {
        // Server didn't stream — yield the whole reply as one delta. An EMPTY
        // reply is the same silent-failure symptom as a delta-less stream
        // (review F-C) — surface it, don't swallow it.
        const full = (await r.json()) as ChatCompletion;
        const c = full.choices?.[0]?.message?.content;
        if (!c) throw new Error('chat: empty non-streamed reply — the agent-side model call likely failed (see /agentlog)');
        yield c;
        return;
      }
      // A silent stream is a FAILED stream: when the bridge's upstream model
      // call errors (e.g. provider 400), the SSE connection itself is 200 but
      // carries zero deltas — swallowing that leaves the user staring at an
      // empty reply with the real cause only in /agentlog. Surface it.
      // (feedback.md F15)
      let sawContent = false;
      let streamErr: string | null = null;
      const onComment = opts?.onActivity || opts?.onNotice
        ? (c: string): void => {
          if (c.startsWith('activity ')) opts.onActivity?.(plainText(c.slice(9)));
          const n = noticeOf(c);
          if (n) opts.onNotice?.(n);
        }
        : undefined;
      let lastThinkingAt = 0;
      const thinking = (): void => {
        // Throttled: reasoning/thinking progress fires many times a second.
        const now = Date.now();
        if (now - lastThinkingAt > 2000) { lastThinkingAt = now; opts!.onActivity!('thinking'); }
      };
      for await (const chunk of iterSseChunks(r.body, onComment)) {
        // LEGACY(framework-migration): hermes's named activity events.
        // hermes streams turn activity as NAMED SSE events on the chat stream
        // (event: hermes.tool.progress / tool.started / tool.completed / …).
        // Route them to onActivity — they are progress, not reply content.
        const ev = (chunk as { __sseEvent?: string }).__sseEvent;
        if (ev) {
          if (opts?.onActivity) {
            const tool = (chunk as { tool_name?: string }).tool_name ?? '';
            if (tool === '_thinking') thinking();
            else if (ev === 'hermes.tool.progress') { if (tool) opts.onActivity(plainText(`tool/call ${tool}`)); }
            else opts.onActivity(plainText(tool ? `${ev.replace(/^hermes\./, '')} ${tool}` : ev.replace(/^hermes\./, '')));
          }
          continue;
        }
        const e = (chunk as { error?: { message?: string } | string }).error;
        if (e) streamErr = typeof e === 'string' ? e : e.message ?? JSON.stringify(e);
        // LEGACY(framework-migration): openclaw's tool-call deltas.
        // OpenAI-standard tool-call deltas (openclaw emits these when the
        // agent invokes a tool mid-turn): narrate, nothing to yield.
        if (opts?.onActivity) {
          const choice = (chunk.choices as Array<Record<string, unknown>> | undefined)?.[0];
          const delta = choice?.delta as { tool_calls?: Array<{ function?: { name?: string } }> } | undefined;
          for (const tc of delta?.tool_calls ?? []) {
            const fn = tc?.function?.name;
            if (fn) opts.onActivity(plainText(`tool/call ${fn}`));
          }
        }
        const d = chunkDelta(chunk);
        if (d.content) { sawContent = true; yield d.content; }
      }
      if (!sawContent) {
        throw new Error(
          streamErr
            ? `chat: upstream error: ${plainText(String(streamErr))}`
            : 'chat: the stream ended without any output — the agent-side model call likely failed (see /agentlog)',
        );
      }
    };
  }

  // ── Responses transport (the long-task surface) ──────────────────────────
  //
  // LEGACY(framework-migration): the prime, openclaw and hermes parts of this note.
  // When the agent declares a `kind: "responses"` route (the prime bridge and
  // 0g-harness natively; openclaw/hermes via the sealed proxy's synthesized
  // layer), a turn is owned by a server-side response id, not by the HTTP
  // connection — so it survives network drops and the sandbox preview proxy's
  // request-duration cap (~300s on mainnet, 0g-sandbox#122). chat/chatStream are
  // REPLACED to ride it: same signatures, but a dropped connection now means
  // "resume from the last sequence number", not "the task died". task/
  // followTask/cancelTask expose the id-level surface for re-attaching later.
  const responsesRoute = routes.find((r) => r.kind === 'responses');
  if (responsesRoute && canAuth) {
    const rPrefix = responsesRoute.prefix.replace(/\/$/, '');

    const taskSnapshot = async (id: string): Promise<AgentTask> => {
      const r = await doFetch(`${rPrefix}/${id}`);
      if (!r.ok) throw new Error(`task: HTTP ${r.status}: ${plainText(await r.text())}`);
      return (await r.json()) as AgentTask;
    };

    // LEGACY(framework-migration): the `_thinking` label, hermes's.
    // Normalize activity labels across serving layers: hermes narrates its
    // reasoning phase as tool_name "_thinking" many times a second — collapse
    // to the throttled "thinking" label the callers already understand.
    const wrapActivity = (onActivity?: (label: string, detail?: AgentActivityDetail) => void): ((label: string, detail?: AgentActivityDetail) => void) | undefined => {
      if (!onActivity) return undefined;
      let lastThinkingAt = 0;
      return (label: string, detail?: AgentActivityDetail) => {
        if (label === '_thinking' || label === 'thinking') {
          const now = Date.now();
          if (now - lastThinkingAt > 2000) { lastThinkingAt = now; onActivity('thinking'); }
          return;
        }
        onActivity(label, detail);
      };
    };

    /**
     * Follow one response to its terminal event, yielding text deltas. The
     * task id is always known before this runs (chatStream submits first), so
     * every attempt is a fresh GET
     * {prefix}/{id}?stream=true&starting_after={seq} — every event carries a
     * sequence_number, so nothing is duplicated or lost across reconnects.
     * Only an explicit abort or a terminal event ends the loop; repeated
     * failures (connection errors or barren attempts) give up with the id in
     * the message so the caller can re-attach later.
     */
    // No bytes for this long means something between us and the agent has
    // gone quiet: the bridges keepalive every 10s, so 90s of true silence is
    // already pathological. Reconnecting then beats waiting out the runtime's
    // own timeout (undici: 300s), and makes the SDK independent of it.
    // Injectable so tests can exercise the recovery in milliseconds instead
    // of waiting out the real threshold.
    const STALL_MS = params.stallMs ?? 90_000;
    // How often the watchdog checks. Derived from the threshold rather than
    // fixed: a hardcoded interval silently coarsens the effective deadline
    // (a 15s poll turned a 90s stall into a 105s recovery) and makes the
    // guarantee untestable at small thresholds.
    const STALL_POLL_MS = Math.max(50, Math.floor(STALL_MS / 6));
    // Backoff between attempts, capped by the threshold as well as by the
    // absolute ceiling: a fixed ladder dominates the give-up horizon whenever
    // the threshold is small (at stallMs=150 it made the give-up path 24s of
    // a 29s suite) and is the last constant not derived from the threshold.
    const backoffFor = (n: number): number =>
      Math.min(500 * 2 ** n, 8_000, Math.max(50, STALL_MS * 4));

    const lostAgent = (id: string | undefined, why: string): Error =>
      new Error(
        `task ${plainText(String(id))}: lost the agent while following (${plainText(why)}) — ` +
        `the task may still be running; re-attach with followTask("${plainText(String(id))}")`,
      );

    async function* followResponse(args: {
      id?: string;
      startingAfter?: number;
      signal?: AbortSignal;
      onActivity?: (label: string, detail?: AgentActivityDetail) => void;
      onNotice?: (notice: ChatNotice) => void;
    }): AsyncGenerator<string> {
      const id = args.id;
      let seq = args.startingAfter ?? 0;
      let sawText = false;
      let terminal: AgentTask | undefined;
      let failures = 0;
      const followedAt = Date.now(); // for the give-up message: total wait, not per-attempt
      // Per-attempt controller: the stall watchdog aborts THIS attempt without
      // touching the caller's signal (which means "stop the task").
      let attempt: AbortController | undefined;
      let lastByteAt = Date.now();

      for (;;) {
        // ONE lifecycle per attempt: the caller's abort link and the stall
        // watchdog are installed before the fetch and torn down only when the
        // attempt is over — headers arriving is not the end of an attempt.
        // (Removing the abort link at the header boundary silently broke Esc
        // mid-stream: the body phase had nothing connecting the caller's
        // signal to this attempt. Review R1.)
        attempt = new AbortController();
        let onOuterAbort: (() => void) | undefined;
        if (args.signal) {
          if (args.signal.aborted) attempt.abort();
          else {
            onOuterAbort = () => attempt?.abort();
            args.signal.addEventListener('abort', onOuterAbort, { once: true });
          }
        }
        lastByteAt = Date.now();
        const progressAt = { seq };
        const watchdog = setInterval(() => {
          if (Date.now() - lastByteAt > STALL_MS) attempt?.abort();
        }, STALL_POLL_MS);

        try {
          // ── open (or re-open) the follow stream ────────────────────────
          let res: Response;
          try {
            const r = await doFetch(`${rPrefix}/${id}?stream=true&starting_after=${seq}`, { signal: attempt.signal });
            if (!r.ok) throw new Error(`HTTP ${r.status}: ${plainText(await r.text())}`);
            res = r;
            lastByteAt = Date.now();
          } catch (e) {
            if (args.signal?.aborted) throw e;
            if (++failures > 5) throw lostAgent(id, (e as Error).message);
            await new Promise((t) => setTimeout(t, backoffFor(failures)));
            continue;
          }
          if (!res.body || !(res.headers.get('content-type') ?? '').toLowerCase().includes('text/event-stream')) {
            throw new Error('task: expected an SSE stream from the responses route');
          }

          // ── consume it ─────────────────────────────────────────────────
          try {
            // The comment callback counts keepalives as liveness — they are
            // exactly what the bridges send during a quiet turn.
            for await (const chunk of iterSseChunks(res.body, () => { lastByteAt = Date.now(); })) {
              lastByteAt = Date.now();
              const sn = (chunk as { sequence_number?: number }).sequence_number;
              if (typeof sn === 'number') {
                // Continuity guard: after a reconnect the replay may overlap
                // what we already consumed — skip those. A FORWARD jump means
                // the server dropped events for us (lagging-follower detach);
                // don't consume past the hole — tear down and resume from the
                // last good sequence, replaying the missing span.
                if (sn <= seq) continue;
                if (sn > seq + 1) throw new Error(`sequence gap: got ${sn} after ${seq}`);
                seq = sn; failures = 0;
              }
              switch ((chunk as { type?: string }).type) {
                case 'response.created':
                  break; // the id is already known — we submitted before following

                case 'response.output_text.delta': {
                  const d = (chunk as { delta?: string }).delta;
                  if (typeof d === 'string' && d) { sawText = true; yield d; }
                  break;
                }
                case 'response.activity': {
                  const label = (chunk as { label?: string }).label;
                  if (args.onActivity && typeof label === 'string') args.onActivity(plainText(label), activityDetail(chunk));
                  break;
                }
                case 'response.completed':
                case 'response.failed': {
                  terminal = (chunk as { response?: AgentTask }).response;
                  break;
                }
              }
              if (terminal) break;
            }
          } catch (e) {
            if (args.signal?.aborted) throw e;
            // Network cut mid-stream, or our own stall watchdog firing —
            // either way the cure is the same: resume from the last sequence.
          }

          if (terminal) break;
          if (args.signal?.aborted) {
            const err = new Error('aborted');
            err.name = 'AbortError';
            throw err;
          }
          // An attempt that delivered NO new event is barren. Real mute
          // servers flush their headers and then say nothing, so those
          // attempts never reach the connection-error budget above — count
          // them here or the client reconnects at the stall cadence for ever
          // (review R2: measured 33 reconnects in 6s before this).
          if (seq === progressAt.seq) {
            if (++failures > 5) {
              throw lostAgent(id, `no events across ${failures} attempts over ${Math.round((Date.now() - followedAt) / 1000)}s`);
            }
            await new Promise((t) => setTimeout(t, backoffFor(failures)));
          }
          // reconnect via GET resume (the id is always known here)
        } finally {
          clearInterval(watchdog);
          if (onOuterAbort && args.signal) args.signal.removeEventListener('abort', onOuterAbort);
        }
      }

      // Notices known only when the turn ends (files it left in the outbox).
      {
        const n = harnessNotice(terminal.harness);
        if (n?.outboxFiles) args.onNotice?.({ outboxFiles: n.outboxFiles });
      }
      if (terminal.status === 'failed') {
        throw new Error(`chat: ${plainText(terminal.error?.message ?? 'task failed')}`);
      }
      if (terminal.status === 'cancelled') return; // owner stopped it — partial text already yielded
      if (!sawText) {
        // Deltas can fall past the agent's replay horizon on a very late
        // re-attach; the terminal snapshot still carries the full text.
        if (terminal.output_text) { yield terminal.output_text; return; }
        throw new Error('chat: the task completed without any output — the agent-side model call likely failed (see /agentlog)');
      }
    }

    client.chatStream = async function* (messages, opts) {
      // SUBMIT and FOLLOW are deliberately two requests. With `stream: true`
      // the submit IS the long-lived stream, which leaves one unresumable
      // window: a failure before the id arrives cannot be re-attached, and
      // the caller can only report a dead task. Submitting WITHOUT stream
      // returns the id in milliseconds, so every long-lived byte after that
      // travels on a GET we can always resume by id. One extra round trip
      // buys the guarantee that a task is never lost to a dropped connection.
      const payload: Record<string, unknown> = { input: withImages(messages, opts?.images, 'responses', await imageNames(opts?.images)) };
      if (opts?.model) payload.model = opts.model;
      if (opts?.thinking) payload.reasoning = { effort: opts.thinking };
      const r = await doFetch(rPrefix, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        signal: opts?.signal,
      });
      if (!r.ok) throw new Error(`chat: HTTP ${r.status}: ${plainText(await r.text())}`);
      const submitted = (await r.json()) as AgentTask;
      if (!submitted?.id) throw new Error('chat: the agent accepted the task but returned no id');
      const saved = harnessNotice(submitted.harness)?.imagesSavedAsFiles;
      if (saved) opts?.onNotice?.({ imagesSavedAsFiles: saved });
      // A task id is a name to re-attach with: one that is not a plain
      // identifier is not handed out to be printed.
      if (TASK_ID.test(submitted.id)) opts?.onTask?.(submitted.id);
      yield* followResponse({
        id: submitted.id,
        startingAfter: 0,
        signal: opts?.signal,
        onActivity: wrapActivity(opts?.onActivity),
        onNotice: opts?.onNotice,
      });
    };

    client.chat = async (messages, opts) => {
      let content = '';
      for await (const delta of client.chatStream!(messages, opts)) content += delta;
      return { choices: [{ message: { role: 'assistant', content } }] } as ChatCompletion;
    };

    client.task = taskSnapshot;
    client.followTask = (id, opts) => followResponse({
      id,
      startingAfter: opts?.startingAfter ?? 0,
      signal: opts?.signal,
      onActivity: wrapActivity(opts?.onActivity),
      onNotice: opts?.onNotice,
    });
    client.cancelTask = async (id) => {
      const r = await doFetch(`${rPrefix}/${id}/cancel`, { method: 'POST' });
      if (!r.ok) throw new Error(`cancelTask: HTTP ${r.status}: ${plainText(await r.text())}`);
      return (await r.json()) as AgentTask;
    };
  }

  // ── The agent's own work: inbox, live feed, activities, reminders ────────
  //
  // An agent that works in the background (commands, subagents, reminders)
  // also opens turns by itself, and their words belong to no chat request.
  // These kinds are where they surface (0g-harness, docs/PROTOCOL.md). Each
  // method is attached only for a kind the agent declares, like chat; agents
  // that declare none of them are unaffected.
  const ownerBase = (kind: string): string | undefined => {
    const r = routes.find((x) => x.kind === kind);
    return r && canAuth ? r.prefix.replace(/\/$/, '') : undefined;
  };
  const query = (params: Record<string, string | number | undefined>): string => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== undefined) q.set(k, String(v));
    const s = q.toString();
    return s ? `?${s}` : '';
  };
  const getJSON = async <T>(what: string, path: string): Promise<T> => {
    const r = await doFetch(path);
    if (!r.ok) throw new Error(`${what}: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json()) as T;
  };
  const postJSON = async <T>(what: string, path: string, body?: unknown): Promise<T> => {
    const r = await doFetch(path, {
      method: 'POST',
      ...(body === undefined ? {} : { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }),
    });
    if (!r.ok) throw new Error(`${what}: HTTP ${r.status}: ${plainText(await r.text())}`);
    return (await r.json()) as T;
  };

  const inboxBase = ownerBase('inbox');
  if (inboxBase) {
    client.inbox = (opts) => getJSON<AgentInbox>('inbox', `${inboxBase}${query({ after: opts?.after, limit: opts?.limit })}`);
    client.ackInbox = (through) => postJSON('ackInbox', `${inboxBase}/ack`, { through });
  }

  // The activity list: /v1/activities, or /v1/tasks, its old name, on a
  // runtime from before the rename. A newer sealed can run an older harness
  // package, which answers 404 on /v1/activities: then the old name. A
  // runtime that declares `task-feed` serves zgh-style tasks on /v1/tasks
  // instead (below), so there is no old name to fall back to.
  const taskFeedBase = ownerBase('task-feed');
  const activitiesBase = ownerBase('activities');
  const legacyTasksBase = taskFeedBase ? undefined : ownerBase('tasks');
  if (activitiesBase || legacyTasksBase) {
    let base = (activitiesBase ?? legacyTasksBase) as string;
    const activityCall = async <T>(what: string, rest: string, post = false): Promise<T> => {
      const send = (b: string) => doFetch(`${b}${rest}`, post ? { method: 'POST' } : undefined);
      let r = await send(base);
      if (r.status === 404 && base === activitiesBase && legacyTasksBase) {
        const old = await send(legacyTasksBase);
        if (old.status !== 404) { base = legacyTasksBase; r = old; }
      }
      if (!r.ok) throw new Error(`${what}: HTTP ${r.status}: ${plainText(await r.text())}`);
      return (await r.json()) as T;
    };
    client.activities = async (opts) =>
      (await activityCall<{ data: AgentActivityInfo[] }>('activities', query({ status: opts?.status, limit: opts?.limit }))).data;
    client.activity = (id) => activityCall<AgentActivityInfo>('activity', `/${encodeURIComponent(id)}`);
    client.stopActivity = async (id) => {
      // `all` is a different request with a different answer.
      if (id === 'all') throw new Error('stopActivity: "all" is stopAllActivities()');
      return activityCall<AgentActivityStop>('stopActivity', `/${encodeURIComponent(id)}/cancel`, true);
    };
    client.stopAllActivities = async () =>
      (await activityCall<{ data: AgentActivityStop[] }>('stopAllActivities', '/all/cancel', true)).data;
    client.activitySteps = (id, opts) =>
      activityCall<AgentTurnSteps>('activitySteps', `/${encodeURIComponent(id)}/steps${query({ max_chars: opts?.maxChars })}`);
    client.activityOutput = (id, opts) =>
      activityCall<AgentCommandOutput>('activityOutput', `/${encodeURIComponent(id)}/output${query({ from: opts?.from })}`);
    client.tasks = client.activities;
    client.taskInfo = client.activity;
    client.stopTask = client.stopActivity;
    client.stopAllTasks = client.stopAllActivities;
  }

  const schedulesBase = ownerBase('schedules');
  if (schedulesBase) {
    client.schedules = async () => {
      const j = await getJSON<{ enabled?: boolean; data?: AgentSchedule[] }>('schedules', schedulesBase);
      return { enabled: j.enabled !== false, data: j.data ?? [] };
    };
  }

  const filesBase = ownerBase('files');
  if (filesBase) {
    client.uploadFile = (name, data) => postJSON<UploadedFile>('uploadFile', filesBase, { name, content_base64: bytesToBase64(data) });
    // Downloads share the files route; an agent whose runtime predates them
    // does not list the GET endpoints, and the proxy answers 404.
    const noDownloads = (what: string, status: number, text: string): Error =>
      status === 404 && /no route|not found|404/i.test(text) && !/no file /.test(text)
        ? new Error(`${what}: this agent's runtime does not serve downloads (update the agent)`)
        : new Error(`${what}: HTTP ${status}: ${plainText(text)}`);
    client.listFiles = async (dir = 'outbox') => {
      const r = await doFetch(`${filesBase}${query({ dir })}`);
      if (!r.ok) throw noDownloads('listFiles', r.status, await r.text());
      const j = (await r.json()) as { data?: AgentFile[] };
      return (j.data ?? []).map((f) => ({ ...f, name: plainText(String(f.name)) }));
    };
    client.downloadFile = async (dir, name) => {
      if (dir !== 'outbox' && dir !== 'inbox') throw new Error('downloadFile: dir is outbox or inbox');
      if (!name || name.includes('/') || name.includes('\\') || name.startsWith('.')) throw new Error('downloadFile: a file name is one path segment, without a leading dot');
      const r = await doFetch(`${filesBase}/${dir}/${encodeURIComponent(name)}`);
      if (!r.ok) throw noDownloads('downloadFile', r.status, await r.text());
      return new Uint8Array(await r.arrayBuffer());
    };
    client.acknowledgeFile = async (name, sha256) => {
      if (!name || name.includes('/') || name.includes('\\') || name.startsWith('.')) throw new Error('acknowledgeFile: invalid outbox file name');
      if (!/^[a-f0-9]{64}$/.test(sha256)) throw new Error('acknowledgeFile: invalid SHA-256');
      const r = await doFetch(`${filesBase}/outbox/${encodeURIComponent(name)}/ack`, {
        method: 'POST', headers: { 'If-Match': `"${sha256}"` },
      });
      if (r.status === 204) return 'deleted';
      if (r.status === 412) return 'changed';
      if (r.status === 405 || r.status === 501) return 'unsupported';
      const text = await r.text();
      if (r.status === 404) return /"code"\s*:\s*"file_missing"/.test(text) ? 'missing' : 'unsupported';
      throw new Error(`acknowledgeFile: HTTP ${r.status}: ${plainText(text)}`);
    };
    client.deleteFile = async (dir, name) => {
      if (dir !== 'outbox' && dir !== 'inbox') throw new Error('deleteFile: dir is outbox or inbox');
      if (!name || name.includes('/') || name.includes('\\') || name.startsWith('.')) throw new Error('deleteFile: a file name is one path segment, without a leading dot');
      const r = await doFetch(`${filesBase}/${dir}/${encodeURIComponent(name)}`, { method: 'DELETE' });
      if (r.ok) return 'deleted';
      const text = await r.text();
      // The harness answers a missing file with "no file …"; anything else
      // that is not found (or a method the route does not take) is a runtime
      // without the delete route.
      if (r.status === 404 && /no file /i.test(text)) return 'missing';
      if (r.status === 404 || r.status === 405) return 'unsupported';
      throw new Error(`deleteFile: HTTP ${r.status}: ${plainText(text)}`);
    };
  }

  const steerBase = ownerBase('steer');
  if (steerBase) {
    client.steer = (text) => postJSON<SteerResult>('steer', steerBase, { text });
    client.steerState = (id) => getJSON<SteerState>('steerState', `${steerBase}/${encodeURIComponent(id)}`);
  }

  const sessionsBase = ownerBase('sessions');
  if (sessionsBase) {
    const sid = (id: string): string => {
      // owner-chat, an owner session, a task, or a session a schedule opened (DSH's `session-…` ids).
      if (!/^(owner-chat|(sess|task)-[a-z0-9][a-z0-9-]{0,62}|session-[a-z0-9][a-z0-9-]{0,90})$/.test(id)) throw new Error(`not a session id: ${plainText(id)}`);
      return `${sessionsBase}/${id}`;
    };
    const clean = (s: AgentSession): AgentSession => ({ ...s, title: plainText(String(s.title ?? '')) });
    client.sessions = async () => ((await getJSON<{ data?: AgentSession[] }>('sessions', sessionsBase)).data ?? []).map(clean);
    client.session = async (id) => clean(await getJSON<AgentSession>('session', sid(id)));
    client.createSession = async (opts = {}) => clean(await postJSON<AgentSession>('createSession', sessionsBase, opts));
    client.promptSession = (id, text, opts = {}) => postJSON<SessionPromptResult>('promptSession', `${sid(id)}/prompt`, { text, ...(opts.mode ? { mode: opts.mode } : {}), ...(opts.thinking ? { reasoning_effort: opts.thinking } : {}) });
    client.cancelSession = (id) => postJSON<{ cancelled: string | null; session: string }>('cancelSession', `${sid(id)}/cancel`);
    client.sessionMessages = async (id, opts = {}) => {
      const q = new URLSearchParams();
      if (opts.limit !== undefined) q.set('limit', String(opts.limit));
      if (opts.before !== undefined) q.set('before', String(opts.before));
      if (opts.maxChars !== undefined) q.set('max_chars', String(opts.maxChars));
      if (opts.tools) q.set('tools', '1');
      const qs = q.toString();
      const r = await doFetch(`${sid(id)}/messages${qs ? `?${qs}` : ''}`);
      const text = await r.text();
      // An older runtime does not have it: an older 0g-harness answers its
      // catch-all 404 ("no route for …"), an older sealed its own ("404 page
      // not found", the path not among the endpoints it forwards).
      if (r.status === 404 && /no route|404 page not found/i.test(text)) return null;
      if (!r.ok) throw new Error(`sessionMessages: HTTP ${r.status}: ${plainText(text)}`);
      const j = JSON.parse(text) as { session?: string; data?: AgentSessionMessage[]; has_more?: boolean };
      const lines = (t: unknown): string => String(t ?? '').replace(/\r\n?/g, '\n').split('\n').map(plainText).join('\n');
      return {
        session: typeof j.session === 'string' ? j.session : id,
        has_more: !!j.has_more,
        data: (Array.isArray(j.data) ? j.data : [])
          .filter((m) => m && (m.role === 'user' || m.role === 'assistant' || m.role === 'tool') && typeof m.seq === 'number')
          .map((m) => {
            const field = (v: unknown, keep: boolean): AgentStepText | undefined => {
              if (!v || typeof v !== 'object' || typeof (v as AgentStepText).text !== 'string') return undefined;
              const t = v as AgentStepText;
              return { text: keep ? lines(t.text) : plainText(t.text), chars: typeof t.chars === 'number' ? t.chars : t.text.length, ...(t.truncated ? { truncated: true as const } : {}) };
            };
            if (m.role !== 'tool') return { ...m, text: lines(m.text) };
            const args = field(m.arguments, false);
            const res = field(m.result, true);
            return {
              seq: m.seq, role: 'tool' as const, text: '', chars: 0,
              ...(typeof m.at === 'number' ? { at: m.at } : {}), ...(typeof m.turn === 'number' ? { turn: m.turn } : {}),
              ...(typeof m.tool === 'string' ? { tool: plainText(m.tool) } : {}),
              ...(args ? { arguments: args } : {}),
              ...(res ? { result: { ...res, is_error: (m.result as { is_error?: unknown }).is_error === true } } : {}),
            };
          }),
      };
    };
  }

  // zgh-style tasks: /v1/tasks with the `task-feed` kind beside it (an older
  // runtime's `tasks` kind alone is the activity list's old name).
  const tasksBase = taskFeedBase ? ownerBase('tasks') : undefined;
  if (tasksBase && taskFeedBase) {
    const tid = (id: string): string => {
      // A task's id, or a scheduled task's (the session id a schedule gave it).
      if (!/^(task-[a-z0-9][a-z0-9-]{0,62}|session-[a-z0-9][a-z0-9-]{0,90})$/.test(id)) throw new Error(`not a task id: ${plainText(id)}`);
      return `${tasksBase}/${id}`;
    };
    const clean = <T extends { title?: string }>(t: T): T => (t && typeof t.title === 'string' ? { ...t, title: plainText(t.title) } : t);
    const taskImages = async (images?: ChatImage[]): Promise<{ images?: Array<{ url: string; filename?: string }> }> => {
      if (!images?.length) return {};
      if ((await harnessFeatures())?.task_images !== true && (await harnessFeatures({ refresh: true }))?.task_images !== true) throw new Error('this agent takes no images with a task: update it, or send the images in chat');
      return { images: images.map((im) => ({ url: imageUrl(im), ...(im.name ? { filename: im.name } : {}) })) };
    };
    client.createTask = async ({ images, ...opts }) => {
      const r = await doFetch(tasksBase, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...opts, ...(await taskImages(images)) }) });
      const text = await r.text();
      let body: { error?: { code?: string }; task?: HarnessTask } | (HarnessTask & { images_saved_as_files?: string[] }) | undefined;
      try { body = JSON.parse(text); } catch { body = undefined; }
      if (r.status === 201 && body) {
        const { images_saved_as_files: saved, ...task } = body as HarnessTask & { images_saved_as_files?: string[] };
        return { task: clean(task as HarnessTask), created: true, ...(Array.isArray(saved) && saved.length ? { imagesSavedAsFiles: saved } : {}) };
      }
      const taken = body as { error?: { code?: string }; task?: HarnessTask } | undefined;
      if (r.status === 409 && taken?.error?.code === 'id-taken' && taken.task) return { task: clean(taken.task), created: false };
      throw new Error(`createTask: HTTP ${r.status}: ${plainText(text)}`);
    };
    client.listTasks = async (opts = {}) => {
      const q = new URLSearchParams();
      for (const st of opts.state === undefined ? [] : Array.isArray(opts.state) ? opts.state : [opts.state]) q.append('state', st);
      for (const [k, v] of Object.entries(opts.metadata ?? {})) q.set(`metadata.${k}`, v);
      if (opts.limit !== undefined) q.set('limit', String(opts.limit));
      const qs = q.toString();
      return ((await getJSON<{ data?: HarnessTask[] }>('listTasks', `${tasksBase}${qs ? `?${qs}` : ''}`)).data ?? []).map(clean);
    };
    client.getTask = async (id) => clean(await getJSON<HarnessTask>('getTask', tid(id)));
    client.taskSteps = async (id, opts) => getJSON<HarnessTaskSteps>('taskSteps', `${tid(id)}/steps${opts?.maxChars !== undefined ? `?max_chars=${opts.maxChars}` : ''}`);
    client.taskInput = async (id, text, opts = {}) => clean(await postJSON<TaskInputResult>('taskInput', `${tid(id)}/input`, { text, ...(opts.mode ? { mode: opts.mode } : {}), ...(await taskImages(opts.images)) }));
    client.cancelTaskRun = async (id) => clean(await postJSON<HarnessTask>('cancelTaskRun', `${tid(id)}/cancel`));
    client.archiveTask = async (id) => clean(await postJSON<HarnessTask>('archiveTask', `${tid(id)}/archive`));
    client.putAwayTask = async (id) => clean(await postJSON<HarnessTask>('putAwayTask', `${tid(id)}/put-away`));
    client.taskFeed = async function* (opts) {
      const res = await doFetch(taskFeedBase, opts?.signal ? { signal: opts.signal } : undefined);
      if (!res.ok) throw new Error(`taskFeed: HTTP ${res.status}: ${plainText(await res.text())}`);
      if (!res.body) throw new Error('taskFeed: expected an SSE stream from the task-feed route');
      try {
        for await (const chunk of iterSseChunks(res.body)) {
          const { __sseEvent, ...data } = chunk as Record<string, unknown> & { __sseEvent?: string };
          if (__sseEvent === 'ready') yield { type: 'ready' };
          else if (__sseEvent === 'task' && typeof data.id === 'string') yield { type: 'task', task: data as unknown as HarnessTaskSummary };
        }
      } catch (err) {
        if (opts?.signal?.aborted) return;
        throw err;
      }
    };
  }

  const proposalsBase = ownerBase('proposals');
  if (proposalsBase) {
    const pid = (id: string): string => {
      if (!/^p-[a-z0-9]{6,40}$/.test(id)) throw new Error(`not a proposal id: ${plainText(id)}`);
      return `${proposalsBase}/${id}`;
    };
    client.listProposals = async () => {
      const r = await getJSON<{ data?: SkillProposalSummary[]; auto_apply?: boolean; staged?: number }>('listProposals', proposalsBase);
      return { proposals: r.data ?? [], autoApply: r.auto_apply === true, staged: r.staged ?? 0 };
    };
    client.getProposal = async (id) => getJSON<SkillProposal>('getProposal', pid(id));
    client.approveProposals = async (ids) => {
      for (const id of ids) pid(id);
      if (ids.length === 1) return [await postJSON<SkillProposal>('approveProposals', `${pid(ids[0])}/approve`)];
      return (await postJSON<{ data?: SkillProposal[] }>('approveProposals', `${proposalsBase}/approve`, { ids })).data ?? [];
    };
    client.rejectProposal = async (id) => postJSON<SkillProposal>('rejectProposal', `${pid(id)}/reject`);
    client.revertProposal = async (id) => postJSON<SkillProposal>('revertProposal', `${pid(id)}/revert`);
  }

  const eventsBase = ownerBase('events');
  if (eventsBase) {
    // The agent sends a keepalive every 10s, so this much silence means the
    // connection is gone — the responses transport's rule, and its knob.
    const stallMs = params.stallMs ?? 90_000;
    const pollMs = Math.max(50, Math.floor(stallMs / 6));
    // A feed has no end to wait for, so a failure never ends it: it backs off
    // to a ceiling and keeps trying. An agent restarting (a settings push
    // restarts its process) is a normal reason to be away for a while.
    const backoff = (n: number): number => Math.min(500 * 2 ** n, 30_000, Math.max(50, stallMs * 4));
    const sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
      new Promise((resolve) => {
        const done = (): void => {
          clearTimeout(t);
          signal?.removeEventListener('abort', done);
          resolve();
        };
        const t = setTimeout(done, ms);
        signal?.addEventListener('abort', done, { once: true });
      });

    client.events = async function* (opts) {
      const signal = opts?.signal;
      let pos = opts?.after;
      let failures = 0;
      while (!signal?.aborted) {
        const attempt = new AbortController();
        const onAbort = (): void => attempt.abort();
        signal?.addEventListener('abort', onAbort, { once: true });
        let lastByteAt = Date.now();
        let sawBytes = false;
        const watchdog = setInterval(() => {
          if (Date.now() - lastByteAt > stallMs) attempt.abort();
        }, pollMs);
        try {
          let res: Response | undefined;
          try {
            res = await doFetch(`${eventsBase}${query({ after: pos })}`, { signal: attempt.signal });
          } catch {
            // the network, or an agent that is not up: try again below
          }
          if (res && !res.ok) {
            const text = await res.text().catch(() => '');
            // A 4xx is an answer (the route is gone, the handle is refused),
            // and asking again gets the same one.
            if (res.status < 500 && res.status !== 408 && res.status !== 429) {
              throw new Error(`events: HTTP ${res.status}: ${plainText(text)}`);
            }
            res = undefined;
          }
          if (res) {
            if (!res.body || !(res.headers.get('content-type') ?? '').toLowerCase().includes('text/event-stream')) {
              throw new Error('events: expected an SSE stream from the events route');
            }
            const heard = (): void => {
              lastByteAt = Date.now();
              sawBytes = true;
            };
            try {
              for await (const chunk of iterSseChunks(res.body, heard)) {
                heard();
                const { __sseEvent, ...data } = chunk as Record<string, unknown> & { __sseEvent?: string };
                const { seq, time } = data;
                if (typeof seq !== 'number') continue;
                const type = __sseEvent ?? '';
                if (type === 'reset') {
                  // The position moves to the agent's cursor, backwards too
                  // (after a /clear). The backlog the agent sends after a
                  // reset is older than it, and is skipped below.
                  pos = typeof data.cursor === 'number' ? data.cursor : seq;
                } else {
                  if (pos !== undefined && seq <= pos) continue;
                  pos = seq;
                }
                yield { type, seq, time: typeof time === 'number' ? time : Date.now(), data };
              }
            } catch {
              // cut mid-stream, or the stall watchdog: reopen from `pos`
            }
          }
        } finally {
          clearInterval(watchdog);
          signal?.removeEventListener('abort', onAbort);
        }
        if (signal?.aborted) return;
        // A connection that carried anything (keepalives included) was
        // healthy until it closed (a proxy's request-duration cap, an agent
        // restart): reopen at once. One that carried nothing backs off.
        if (sawBytes) failures = 0;
        else await sleep(backoff(++failures), signal);
      }
    };
  }

  // Owner-only: read the agent's own process log. Gated on the wallet-backed
  // signer (not `canAuth`) — /log/agent verifies a per-request owner signature,
  // so a client holding only a shared bearer token can't read logs.
  if (params.logAuth) {
    const logAuth = params.logAuth;
    client.logs = async (opts) => {
      const { message, signature, headers: extra } = await logAuth();
      const r = await fetch(`${base}/log/agent`, {
        headers: { 'X-Auth-Message': message, 'X-Auth-Signature': signature, ...extra },
        signal: AbortSignal.timeout(30_000),
      });
      if (!r.ok) throw new Error(`logs: HTTP ${r.status}: ${plainText(await r.text())}`);
      const text = await r.text();
      if (opts?.tail && opts.tail > 0) {
        return text.split('\n').slice(-opts.tail).join('\n');
      }
      return text;
    };
  }

  return client;
}
