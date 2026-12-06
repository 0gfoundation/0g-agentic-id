# The conversation: one timeline per agent, and what survives

How the agent's conversation is kept: the contract, where it lives, `/clear`
and `/compact`, and the boundaries. Chinese mirror: `CONVERSATION.zh.md`.

## 1. The problem

An agent's conversation must survive a **framework process restart**, and
restarts are frequent: every settings push is a Stop+Start (`manager.Reload`;
so is `/think` on 0g-harness older than 0.2.1, from 0.2.1 it sets a
per-message level), and a crash replays the same path. Held only in the
harness's process memory, the conversation would be lost at each of them; a
client replaying its own copy would make the client the store for state the
harness owns, and would lose what the client never saw (tool internals).

So **the harness persists its own conversation, in the container**, and the
client stores nothing.

## 2. The invariants (the contract)

Bind every adapter.

1. **The conversation survives a process restart, and the HARNESS owns it** —
   not the proxy (a proxy that re-implements session management is a second,
   lossy source of truth), not the client (a window, not a store). A starting
   framework resumes the persisted conversation if one exists.
2. **One default conversation per agent; further sessions are the OWNER's.**
   The default has a fixed identity (`owner-chat`) and sits behind the
   stateful doors (chat/completions, Responses). 0g-harness lets the owner
   open more sessions (`/v1/sessions`, zgh-style: fresh, a fork of another
   session's log, or resumed) and runs each task (`/v1/tasks`) in a session of
   its own; a schedule may open either (a new session, or a new task, at a
   delivery). They are not an isolation boundary and are not offered to anyone
   but the owner: every session is the same agent with the same owner, sharing
   persona, skills, long-term memory, home and credentials — only the
   conversation is its own. One driver seat (CONFIG_SURFACE §8.1) covers them
   all. A caller who is not the owner never reaches a session: services and
   hosted programs answer them (MCP_SERVICES.md). 0g-harness's subagents (an
   owner switch) run in sessions of their own that are not owner sessions:
   one-shot workers in memory only, never persisted, never addressable by a
   client, with tools to read and nothing else; what they find reaches their
   parent session as a notice.
3. **Stored on the container's writable layer, in an UNTRACKED path** —
   off-chain by construction: outside every chain-tracked role, so no watcher
   tick commits it and no transfer conveys it. Guaranteed by construction,
   not by a runtime check: every store path is a compile-time constant the
   adapter keeps outside its role trees (`RoleSpec` deliberately carries no
   filesystem path, so a generic platform-side validation is not even
   expressible) — the adapter's `paths.go` records the classification
   (`conversationPath`).
4. **A container recreate clears it — by design.** `reset` means "fresh
   start"; what should survive is already distilled into the chain-tracked
   memory roles (`memory/`, `memory-public/`). The conversation is working
   context, not an asset.
5. **`/clear`: wipe it without a recreate.** Owner-signed, the settings-push
   grammar. Fresh conversation; the files are deleted. Its gentler sibling
   **`/compact`** keeps the conversation: the harness's own compaction
   replaces the older history with a summary, no restart (§3,
   `framework.SessionCompactor`).
6. **The client stores nothing.** The harness keeps the conversation and
   reads only the newest user message of a chat request, so re-sending an
   edited history does not rewind it (`FrameworkRoutes`). A client that shows
   earlier turns reads them back from the agent (`/v1/sessions/{id}/messages`;
   the CLI reads the session it chats in when it enters an agent) or keeps its
   own screen buffer — UI, not state.
7. **The store is bounded.** It only grows until rotated, and disk is finite
   and shared across several agents on a runner — an unbounded store is a
   real disk-fill risk, not theoretical. A REQUIREMENT, not "someday".
   Rotation runs at OPEN (boot) — a store cannot be rewritten under a live
   writer — so a single marathon boot grows until its next restart; with
   restarts as frequent as settings pushes make them, the ceiling is enforced
   often in practice. 0g-harness's rule is in §4.

## 3. The architecture: a generic proxy, the conversation in the harness

The conversation lives in the harness. The shared proxy holds no transcript
and never branches on a framework name: every door to the conversation —
`/v1/chat/completions`, `/v1/responses`, `/v1/sessions` — is a route the
harness declares and serves itself (`internal/framework/harness/spawn.go`
`FrameworkRoutes`), and the proxy forwards the endpoints it lists. Two
optional capabilities let sealed act on the conversation; the adapter answers
each in its own package (`internal/framework/harness/conversation.go`):

- **`framework.SessionClearer`** — wipe the store; `main.go` restarts the
  process after a successful clear (`manager.Reload`). The proxy exposes one
  owner-signed `POST /_seal/clear` (tag `0GSealClear`, the settings-push
  grammar, seat-gated) and the CLI has `/clear`. A signed clear may be
  replayed inside the freshness window: it is idempotent, the store is
  already gone (`internal/proxy/clear.go`). The answer says that chain-tracked
  memory is untouched.
- **`framework.SessionCompactor`** — run the harness's OWN compaction on
  demand: the older history becomes a summary, the newest item stays as is,
  the process keeps running. The proxy exposes an owner-signed
  `POST /_seal/compact` (tag `0GSealCompact`, the clear grammar, seat-gated)
  and the CLI has `/compact`. Two guards a clear does not need: one compaction
  at a time (a second answers 409); and a signed request is accepted once — a
  compaction makes one or more model calls and is not idempotent, so unlike a
  clear it must not be replayable inside the freshness window (keyed on the
  signed message, so a re-spelled or malleated signature is the same
  request). The harness's own "not now" (a compaction already queued or
  running, the session changed under it) is a 409 too
  (`framework.ErrCompactRefused`), not a failure. The run is detached from
  the request: a dropped connection does not abort it, it runs under its own
  15-minute deadline (`internal/proxy/compact.go`, `compactTimeout`), and the
  outcome is logged. That matters because a long summary outlasts the client
  — Node's fetch gives up after 300s without an answer — so the CLI reports
  no answer as "the agent may still be compacting — /startuplog shows the
  outcome", not as a failure. The adapter calls the harness's
  `POST /v1/compact` (`CompactSession`, which waits up to 14 minutes, longer
  than the harness's own 10-minute bound on a running compaction). The harness
  runs the composition's `compactNow` on `owner-chat`, queued behind running
  turns until the agent is idle, one pending at a time; the summary is written
  by the model the harness runs, at an output cap of 16384, below a turn's
  32768 — the engine's own 8192 when the catalog gives no budget
  (`CONFIG_SURFACE.md` §3.2). It answers "nothing to compact" (200, not a
  failure) when its engine finds nothing to fold, and, without a model call,
  when nothing has been said since the last `/compact`.

Compaction stays the harness's own; the platform never parses a conversation —
`/compact` only triggers it.

## 4. 0g-harness's store

sealed hands the harness one path, `SEAL_CONVERSATION_FILE` =
`/root/.dsh/owner-chat.session.jsonl` (`conversationPath`, an untracked child
of `$DSH_HOME`), and the harness keeps all of its persisted owner state at
that name or beside it as `<file>.*` (0g-harness `src/main.mjs`,
`src/store/`):

- **Persist and resume.** DSH's own session persistence (its JSONL backend)
  keeps the owner's root sessions — `owner-chat`, the owner's other sessions,
  the tasks and the sessions a schedule opens — under `<file>.dsh/`, and a
  boot resumes `owner-chat` from it (`src/store/owner-persistence.mjs`,
  `src/composition.mjs`). Subagent sessions stay in process memory. Beside it
  sit the turn records (inbox and activities, `<file>.records.jsonl`), the
  session index (`<file>.sessions.json`) and the tasks (`<file>.tasks`).
- **The file itself** holds a checkpoint of `owner-chat` in the log format of
  0g-harness 0.1, so a 0.1 harness can still read the conversation; a 0.1 log
  with no current store is converted at the first boot
  (`src/store/conversation-compat.mjs`).
- **The bound (invariant 7).** At open, when `<file>.dsh/` or the file has
  reached 8 MiB (`SEAL_CONVERSATION_ROTATE_BYTES`), both are archived and the
  conversation starts fresh, with a log line saying so; only the most recent
  archive per reason is kept. The chain-tracked memory roles keep what the
  agent chose to keep.
- **Clear.** sealed's `ClearSession` removes the file and every `<file>.*`
  entry beside it — the session store, the archives, the turn records and the
  rest — then the harness restarts, so the inbox, the owner's other sessions
  and the task list start empty as well. `$DSH_HOME` is the agent's, so the
  entries are found by listing it and removed through `internal/privsep`: no
  link is followed, and whatever sits at a name is removed itself (a
  directory with its contents), so an entry the agent put there cannot make
  the clear fail.

## 5. What this deliberately does not do

- **No proxy-held conversation, and zero framework knowledge in shared
  code** — the proxy holds no transcript, never branches on a framework name,
  and forwards the doors the harness declares.
- **No chain storage** — working context, not an asset; durable knowledge
  flows through the memory roles, and a conversation on chain would convey on
  transfer (wrong for private chat).
- **No `previous_response_id` addressing, and no sessions for anyone but the
  owner** — invariant 2; a session is addressed by its id on `/v1/sessions`.
- **No platform compaction** — the harness compacts the MODEL CONTEXT itself,
  and the platform never parses its store. `/compact` does not change this: it
  only asks the harness to run its own compaction now.
- **No cross-machine sync** — the store is per-container; clients hold
  nothing. A client that wants to *display* scrollback reads it back or keeps
  its own screen buffer — UI, not state.

## 6. Tests

The harness's `npm test` covers the store against its locked DSH tree:
`test/persistence.test.mjs` (only owner sessions reach the durable store, the
ceiling at open, the 0.1 checkpoint round trip, the conversion of a 0.1 log)
and `test/regression/sessionstore_regression.mjs` (the 0.1 log format). On
sealed's side: `internal/framework/harness/compact_test.go`,
`internal/framework/harness/hardening_test.go` (what `ClearSession` removes,
and a directory at the conversation's name), `internal/proxy/clear_test.go` and
`internal/proxy/compact_test.go`.
