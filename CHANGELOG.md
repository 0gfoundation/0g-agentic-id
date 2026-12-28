# Changelog

Release notes, one section per version, newest first, in English. A section is
written in the same pull request that sets the version number, and its heading
loses `(unreleased)` when the version ships.

- The first line of a section is the one-line summary the CLI shows. The whole
  section (at most 4000 bytes) is what `0g-agentdna releases` and the release
  emails show.
- Each environment's release file is generated from this file plus that
  environment's own dates and images, `releases/<env>.json`
  (`attestor/scripts/release-entry.mjs`; attestor README, "Announcing a
  release").

## 0.7.0 (unreleased)

Sign in once from a browser and run your agents with no further wallet prompts, and let a platform act for you on the agents and actions you choose.

- Sign in from a browser: your wallet signs one session record for a key the browser keeps, valid for up to 7 days. With it the browser does the daily work on every agent you own (status, the agent's session, logs, settings, reading credentials and answering their requests, upgrades, start and stop) and the wallet is not asked again. Deploying, cloning, transfers, credential changes and deposits always ask the wallet. Sign one browser out without the wallet, or every browser with it: the attestor refuses a signed-out key at once, each agent within about a minute. SDK: `createSessionLogin`, `AgentDNA.fromAttestor(url, { delegation })`, `delegations.list`, `delegations.revoke`, `delegations.revokeAll` (`docs/delegations.md`).
- Authorize a platform: your wallet signs one operator record naming the platform's address, the agents it may act on and what it may do there: start, stop, status, its session and tasks, logs, settings, updates from the template. It never gets credentials, and never deploys, clones, transfers or pays. The record may expire; the attestor lists it, and you revoke one record or every platform at once. SDK: `createOperatorRecord`; CLI: `0g-agentdna operator issue`, `operator list`, `operator revoke <id>`, `operator revoke all`.
- Start and stop from a signed-in browser or a platform: you allow AgentDNA once, with one wallet signature, to start and stop your agents' sandboxes. The provider keeps that permission and bills as before; revoke it any time. SDK: `ensureSandboxGrant`, `sandboxGrant.status`, `sandboxGrant.allow`, `sandboxGrant.revoke`; a start or stop without it fails with `SandboxGrantMissingError`.
- Pay from a 0G account: where the attestor offers it, your wallet's 0G account pays an agent's sandbox by the minute, in USD, with no deposit and nothing to acknowledge. You see the price and sign the highest one; AgentDNA needs your permission once. CLI: `deploy` asks who pays, `reset <id> pay=0g-account` moves an agent, `account` manages the permission. SDK: `payFrom`, `sandboxOffer`.
- Saves: AgentDNA sends and pays the on-chain update of every save. Where the attestor offers it, your 0G account can pay for an agent's data too: give the agent a card with a monthly amount. The data moves to the new storage at the next start and stays there. Files of old versions are deleted there after a day, so the card pays only for the present version, the five before it, and what a clone still needs. CLI: `storage <id> card <usd>`. SDK: `storage.giveCard`.
- Credential sets are signed by your wallet alone. A browser key lists your entries (never values), shows waiting requests and approves or denies them; a change asks the wallet for one signature, the set itself. SDK: the writes of `credentials` (`put`, `remove`, `setAllowReveal`, `setModelKey`, `removeModelKey`) take the owner's `wallet`. An agent still on 0.6 takes a change made this way at its next start, or at once with one more signature (`credentials.apply(sealId, { wallet })`).
- Sandboxes: a deploy that failed no longer leaves a sandbox that bills, and `retry` finishes it under the same identity. Those that failed starts left running are stopped after the upgrade. When an agent stops answering, its sandbox is stopped instead of deleted, so a start brings it back with its files. The same start helps when the sandbox itself failed. A new version of the attestor needs no acknowledgement any more.
- Post-quantum keys: an agent's data keys can be sealed with ML-KEM-768 beside ECIES. Off until the attestor turns it on.
- Operators appointed with `setOperator` since 0.5.0 work as before.

What to do: `npm install -g @0gfoundation/0g-agentdna@0.7.0`. No reset is needed. A running agent moves to the new runtime by itself within five minutes once the earlier one is delisted, or now when you pick it in its settings (`/settings versions`). Starting and stopping from a browser or a platform needs a sandbox provider that keeps owner grants.

## 0.6.2

Skills can carry their own checks and tools, the agent proposes skill changes from its hired work, and background tasks take images, keep a plan you can follow, answer you while they work and reopen when you write to them.

- Skill plugins (0g-harness): a skill may carry `plugin/index.mjs`, loaded into the harness: it can check tool calls before and after they run, send a turn back before it ends, and add tools. A plugin that keeps throwing is switched off for the session; one that stalls or crashes the harness is named, stays off until its files change, and the harness starts again by itself (0g-harness `docs/SKILL_PLUGINS.md`).
- Skill proposals: what the agent learns from hired jobs becomes a proposed change to its skills, which you review with `/proposals` (show, approve, reject, revert) or let apply by itself with `/proposals auto on`; a change to a skill's plugin code always waits for your review.
- Tasks: a task takes images and several lines of text; the agent keeps a plan (`plan_update`) that shows above the input while it works and is asked to bring it up to date, can start tasks itself, and lists the files it wrote with its report. A model error or a response that drops its tool calls is retried, and when the model stays unavailable for minutes the run waits and goes on instead of failing. A message you send while it works gets a short answer at its next step. A task you put away or archive comes back when you write to it; its own reminders do not reopen an archived task.
- CLI session: one list for tasks and sessions; a task works like a session (what you type goes to it, Esc stops its run); a task's question opens an answer box with its options; logins a task asks for come up at once with their link; multi-line history recalls whole messages; `/settings` says when a change did not reach the running agent.

What to do: install the CLI with `npm install -g @0gfoundation/0g-agentdna@0.6.2`. No reset is needed. A running agent moves to the new runtime by itself within five minutes once 0.6.1's is delisted, or now when you pick it in its settings (`/settings versions`).

## 0.6.1

Background tasks go on across restarts and say when they need you, a failed first boot retries, and MCP servers that use a credential reach their service.

- Tasks across restarts (0g-harness): a task the agent was running when its harness restarted, after a settings change or a crash, goes on where it stopped, and messages you sent it that it had not read yet open the resumed run. A run resumes after at most 2 crashes an hour. A tool call whose arguments the model got wrong goes back to the model to fix instead of failing the run, and a reply cut off at the output limit continues, up to 3 times. A failed HTTPS handshake on a web request is an error the agent sees, not a crash. A task's steps list its helpers and what they used, also after a restart.
- CLI session: a background task that needs you says so when it happens, not only when its run ends: a question or an action it recorded (`◆ task … has a question`), a run that stopped without a result, and a browser hand-off from any turn, a task's included (`⚑ the agent needs you (task …)`), which opens the standby page when you are not on it.
- First boot: when a new container's first start fails, for example on a model key that does not fit the provider, the agent reports why and starts again, on the last settings that worked, instead of leaving the container idle until a reset.
- After the harness crashes, `/log/agent` opens with the previous run's last lines.
- An `others.mcpServers` server over HTTP whose `headers` carry `Authorization: Bearer [[credential:<name>]]` gets the credential filled in; before, the connection went past the credential proxy and sent the placeholder. The agent's own Node scripts go through the proxy too.
- `0g-agentdna update` installs the newer of the CLI version the attestor you use asks for (`GET /config` `cli_latest`, once that version is on npm) and npm's `latest`, so on a network that moves first it no longer stops at npm's `latest`. Without an attestor, or when its version is not on npm, it takes `latest` as before; it never installs an older version. `update --json` adds `source` and `attestorUrl`.

What to do: install the CLI with `npm install -g @0gfoundation/0g-agentdna@0.6.1`. No reset is needed. A new agent starts on this version; a running one takes it at its next start once 0.6.0's runtime is delisted, or now when you pick it in its settings (`/settings versions`).

## 0.6.0

Every agent now runs on 0g-harness, which brings a browser that hands human checks and your own logins to you, web logins kept as credentials, clones that take in their upstream's later changes, and a CLI session that shows the whole conversation.

- One framework: openclaw, hermes and prime-agent are retired; deploy and reset ask no framework and `list` shows none. A reset converts an agent on one of them to 0g-harness: its persona, memory files and skills move to 0g-harness's places, its other files to `skills/legacy-<framework>/`. Data that cannot be read stops the boot and leaves the chain as it was; the agent's first commit after the reset replaces the old data on chain.
- Browser hand-off (with the browser on in the agent's settings): a human check on the agent's tab (Turnstile, hCaptcha, reCAPTCHA, Arkose) is handed to you on the agent's standby page, one link per owner. You see and click only the check's box; keys and the clipboard do not reach it. A hand-off left alone for 5 min goes back to the agent. For steps you take yourself (your own login, a payment), the agent hands you its whole browser and waits until you press Done. In a CLI session the standby page opens in your browser when the agent hands it over.
- Web logins: `cred <agent> connect <name> site=<domain>` opens a clean browser on your computer; you log in, and only that site's login goes, sealed, to the agent. Your password and other sites' logins stay with you. `remote=yes` logs in on the agent's own browser instead, through the standby page. The agent keeps the login across restarts and new sandboxes and uses it only on those sites; `cred <agent> disconnect <name>` makes its browser forget it.
- Clone merge: on a clone, `/merge` takes in what its upstream changed since, without losing the clone's own changes. Items only the upstream changed are taken; items both changed are merged by the agent as a task, which may ask you. Items it leaves to you keep the clone's version, and the next `/merge` brings them back. The upstream's clone policy decides who may merge. Entering a clone's session says when its upstream has a newer version; `/merge status` shows where a merge stands.
- CLI session: entering an agent prints its conversation so far, read back from the agent, and switching session or agent prints that one's. An agent card at the foot shows its phase, an agent that has gone quiet, the sandbox balance you can spend and how long it lasts, and files waiting for you: they are no longer saved by themselves, Ctrl-O saves the one you pick (`/files auto on` saves each new one again). `/sessions`, `use`, `deploy` and `rate` let you pick with the arrow keys; `/use <id>` moves to another agent; `list --running`. As in Claude Code, a command's name stands out from your messages and its output sits under it after `⎿`, errors in red.
- Subagents on other providers: turning subagents on opens a picker of the attestor's providers and their models, and asks for a key for a provider that has none. A changed list applies to new sessions and tasks; the main session takes it after `/clear`.
- `whoami` and `login` show each provider with `key set` or `no key` on this computer, the default marked.
- A message you send while the agent works on a turn it opened itself asks it to finish the step it is in and end that turn, so your message is answered soon.

What to do: install the CLI with `npm install -g @0gfoundation/0g-agentdna@next` (an agent with a web login needs it for `cred ls`). The browser hand-off needs the new 0g-harness image: reset the agent to take it. A reset keeps its persona, skills, settings and the memory kept on chain; the conversation starts fresh. An agent on openclaw, hermes or prime-agent stays on its old container until you reset it, with this CLI: an older one cannot reset or start it. The rest reaches a running agent once you pick this version in its settings (`/settings versions`) or the earlier one is delisted.

## 0.5.3

On 0g-harness: a thinking level per message, the steps of a turn or task for you, helpers that work in parallel, and the sandbox's resources and notices.

- Thinking: `/think low|high|max` in the CLI session sets the level of your next messages, with no signature and no restart; `/think default` goes back to the saved level (SDK: `thinking` per message, `features().turn_effort`).
- Steps: `/steps` shows how the latest turn, or every turn of a task, went: each model call with its tokens and time, each tool call with what it ran and the start of its result. `/output <id>` prints what a background command wrote (SDK `activitySteps`, `taskSteps`, `activityOutput`).
- Helpers (with `others.subagents` on): the agent hands self-contained parts of a job to helpers and waits for their results with `subagent_wait` instead of sleeping; a message from you ends the wait. Helpers can read web pages and images. A task waits for the helpers it started before it records its outcome, and its own turns stay out of your inbox.
- When the 0G router's stream breaks off, the agent retries the model call up to four times, and the reply keeps only the retry's words.
- Sandbox resources: the agent can read its sandbox's CPU, memory, task and disk limits and use, and the provider's notices (disk near full or over its size, low balance, maintenance) with their deadlines (`seal_environment`). On 0g-harness it clears package caches near a full disk and saves its sessions ahead of an announced stop. A notice is information for the agent, never an instruction to sign, pay or send anything. A sandbox whose runner does not publish these figures reports them as unavailable.

What to do: install the CLI with `npm install -g @0gfoundation/0g-agentdna@next`. No reset is needed. A new 0g-harness agent starts on this version; a running one keeps its version until you pick this one in its settings (`/settings versions` lists them) or the earlier one is delisted.

## 0.5.2

Files created by 0g-harness are acknowledged by revision, and model settings survive a sealed runtime handoff.

- After saving a file, the CLI acknowledges the exact revision it downloaded. If the agent overwrites the same name during the transfer, the newer revision stays available. The CLI can find a previously saved revision under a numbered filename. With an older runtime, it keeps the remote copy when it cannot acknowledge it safely.
- File delivery guidance now explains when automatic downloads run and how to download a file manually. Existing sessions whose titles start with a number can be reopened by quoting their title.
- Pasting a line that ends in the last terminal column preserves the plain CLI’s scrollback.
- Model and credential updates distinguish changes applied to a running agent from changes saved for its next start. A sealed handoff no longer rolls back the selected model.
- The schedule list shows the interval and run count for repeating jobs, marks overdue runs as due now, and shows when the next run time is unknown.

On testnet, install the CLI with `npm install -g @0gfoundation/0g-agentdna@next`.

## 0.5.1

Pasted slash commands execute in the CLI, file deliveries retry automatically, and 0g-harness reports when a hosted service has stopped.

- The CLI accepts quoted activity IDs and session titles, looks up short IDs in the latest 500 activities, and groups a turn’s tool calls on one line. The deploy wizard selects 0g-harness by default when it is offered.
- A session opened while its agent is stopped can save files and clean up remote copies after the agent starts. Failed transfers retry, and each successful save prints the local path once.
- The CLI includes a 0g-compute credential preset. Owners can store a model key while the agent is stopped and use it on the next start.
- On the updated 0g-harness runtime, hosted services start on OverlayFS snapshots and report their lifecycle state in `/hello`. The SDK and CLI omit stopped services from the list of callable services.

On testnet, install the CLI with `npm install -g @0gfoundation/0g-agentdna@next`.

## 0.5.0

Layered runtime (the sealed program and the 0g-harness package update themselves), owner credentials, operators, sessions and tasks, configurable web search, a new CLI agent session.

- Runtime: an agent runs a base image, a sealed program and, on 0g-harness, an official harness package, each on the trust registry. When a sealed or harness version is delisted, the agent moves to the newest listed one by itself, with no reset. On 0g-harness the image no longer carries the sealed program or the harness: at every start they come from the trust registry, so later versions reach every agent, stopped or new, without a reset. `/hello` says in one plain sentence what each route is for. A memory commit that returns to content uploaded earlier in the same run reuses it instead of uploading it again.
- Credentials: the keys an agent uses, the model key included, are kept in an owner-signed credential set and filled in by sealed on the way out; the agent never holds them (`0g-agentdna cred`).
- Operators: an owner can appoint one operator wallet that creates, funds and controls the agent's sandbox; the NFT and the settings stay with the owner (SDK `setOperator`).
- 0g-harness: long-term memory in private and public folders, image and file exchange, downloads, mid-turn steering, sessions and long tasks, an activity list, web fetch and web search (the search service is configurable), subagents on further models, a browser (off by default), hosted services with their own data. Files you send and files the agent leaves for you stay on the agent for up to 30 days, and one it left goes once you have downloaded it (SDK `deleteFile` removes any); the agent tells you what it made, not where it put it. When web search is off, the agent is told why and tells you instead of working around it.
- CLI agent session: an input box like Claude Code's, with a status line and tool calls summed up in one line. While the agent works, Enter adds a message to its turn (0g-harness), Tab queues it for the next turn and ↑ takes a queued one back; Esc stops the turn and puts unsent messages back in the box. On 0g-harness, a file dragged into the terminal goes with the message, and files the agent leaves for you are saved to `~/agentdna/<agentId>/outbox` by themselves (`/files auto off` stops it). `/sessions`, `/tasks` and `/activities` fit the terminal and take short ids (`/sessions switch 2`); `/hello` is short (`/hello full` prints every route).
- CLI: multi-line input; `releases`; a notice when one of your agents should move to a new version; errors in one or two plain lines that say what to type; `login` and the deploy wizard check each answer and ask again; amounts are checked before any transaction.
- `retry` is always signed by the owner, and the attestor refuses an unsigned one; when the agent's container failed or was stopped, a retry also creates a new one.
- Node.js 24.22.3 (the November 2026 security release).

What to do: update the CLI (`0g-agentdna update`), then reset each agent (in `0g-agentdna`: `reset <agent>`) before the date this notice gives. Until then your agents keep running. A reset keeps the agent's persona, skills, settings and the memory kept on chain; the conversation starts fresh.
