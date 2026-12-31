# Attestor: when the attestor stops a sandbox and what the row records

The owner pays for a sandbox while it runs. Six paths write a final stage (Stopped or Failed) to a row:
- **the heartbeat sweep:** a running row whose agent stopped reporting;
- **the provision deadline:** a submitted row whose container never reported;
- **the owner's stop;**
- **a container's `error` report;**
- **the public `/probe`;**
- **a refused `/provision`.**

All six follow one rule. The first three follow the table below; the last three are under "The other paths".

## The rule
- **A row is written Stopped or Failed only in two cases:**
  - the provider reports the sandbox is not running (Draining, Down, Missing, Crashed or Broken, below);
  - a stop call for it has just succeeded.
- **A path that gives up on a sandbox the provider reports running or starting stops it first.**
  - If the stop fails, or the provider cannot be read, the row keeps its stage.
  - One warning is published, and the same path tries again on its next pass. Its clocks are not reset.
- **Just before any stop the sweep or the deadline makes, the row is read again.** The stop goes ahead only if the row is unchanged since the pass read it:
  - the same stage and the same sandbox id;
  - for the sweep, the heartbeat is still stale;
  - for the deadline, the row is still Submitted past its deadline.

  The write after the stop carries the same condition.
- **None of these paths deletes a sandbox in which the agent ran.** Its disk is the only copy of what the agent has not saved, also when the provider reports `error`. It goes when a reset or a retry replaces it, or with a transfer. Only the deadline deletes one, and only an `error` or `build_failed` sandbox that was made for the very boot that failed and in which the agent never came up: the row has no `provision_timeout_reason`, the sandbox holds the boot's current ticket, and the agent has neither fetched its keys nor reported from it. After a reset or a retry that was cut off the row still names the old sandbox, which holds a ticket of before: it stays. Sandboxes that no row holds any more are deleted by the reaper (under "The other paths").

## The provider's view
There is one classifier, `ProviderView::of(state, desired_state)`, used by all three paths.

| View | Provider state |
|---|---|
| Running | `started`, desired not `stopped`, `archived` or `destroyed` |
| StartPending | a start state with desired `started`; or `stopped`, `stopping`, `archived` or `archiving` with desired `started` |
| StartStuck | a start state with no desired state |
| Draining | `started` or a start state, with desired `stopped` or `archived` |
| Down | `stopped`, `stopping`, `archived` or `archiving`, desired not `started` |
| Missing | the provider answers 404 |
| Crashed | `error`, desired not `destroyed` |
| Broken | `build_failed`, `destroyed`, `destroying`, or desired `destroyed` |
| Unknown | the lookup failed, no sandbox id, or a state not listed here |

The start states are `starting`, `restoring`, `creating`, `pulling_snapshot`, `pending_build`, `building_snapshot` and `pending`.

**A crashed sandbox still has the agent's disk, and a start can bring it back.** So its agent counts as asleep, and its owner is offered the start. Only when the provider refuses that start with a 400 (it is neither busy nor short of anything, it cannot start this sandbox) does the row become Failed, and a reset is what is left.

## The start limit
- A sandbox seen StartStuck gets 30 minutes.
- The first pass of either the sweep or the deadline that sees it stores `start_seen_at` in the row, using the worker's clock.
- `start_seen_at` is cleared:
  - when a pass sees Running, StartPending, Draining, Down, Missing, Crashed or Broken. Unknown keeps it, so an unreachable provider cannot restart the clock;
  - on every owner start (including one that changes nothing), every owner stop that succeeds, every reset and every transfer. A failed stop, the owner's included, keeps it;
  - on a new deploy;
  - after the stop that ends the limit succeeded and the row was recorded.
- StartPending has no limit: the provider is working on the start, and the owner can stop it.

## The queue
- **Stops have a lane of their own.** The worker takes up to eight stops at once beside the up to sixteen jobs it runs of every other kind, so a provider slow at someone's create holds up nobody's stop. Eight stops that hang hold up neither a create nor the ninth stop for longer than one of them takes to its limit.
- **A worker that is told to stop finishes what it has.** After SIGTERM it takes no new job and ends once those that run are done; `docker-compose.yml` gives it a minute. A job that takes longer is cut off and left to the reaper.
- **One agent's requests keep their order.** A job is taken only when no older job of the same agent is waiting and still able to run, or running with a sign of life in the last 60 seconds; a running job without one counts as dead and is left to the reaper. A stop that is taken on voids the waiting starts, resets and retries of the same agent (error `superseded by a later stop`): the stop was the last word of the ones before it.
- **A request that ran out is not taken on.** A start or stop whose signature has ended when it arrives is answered 400 `the signed request has expired; sign again`, on the deposit way as on the account way. It voids nothing.
- **One signed stop is one stop.** A second copy that arrives while the first one still waits gets the first one's job and voids nothing that was signed in between. A copy of a stop that was used already is refused.
- **A dropped request does not vanish.** A start, stop or reset that ran out before its turn is written into the agent's row and published as `start|stop|reset refused: the request ran out before its turn came; sign it again`, unless a later request of the same agent already tells — the teardown a sale enqueues is such a later job, so a stop dropped behind a sale says nothing. The reaper runs every 15 seconds, so the words come within 15 seconds. A request that arrived twice is only logged, its first copy tells; so is one signed by somebody who is no longer the agent's owner or operator.
- **A request that fails says why.** Whatever ends a start, stop or reset without a change in the agent's row is written there in the same form, `start|stop|reset refused: <reason>`:
  - The chain did not answer. It is asked again after 1 second and after 3 more, then: `the chain did not answer; sign it again`. A call that reverts is an answer and is not repeated.
  - The sandbox broker, through which the agent's sandbox is paid from a 0G account, could not be reached: `the sandbox broker is not available right now; try again`.
  - The attestor was restarted in the middle of it, or the job crashed. Five minutes later: `the attestor was restarted while it was at it; sign it again`, for a reset `the attestor was restarted while it was at it; look at the agent and reset it again`. A refusal of the same kind of request that the row has told since then stays instead.
  - The owner renewed the operator's authorization while the operator's request waited: `the operator's authorization was renewed since; sign it again`.
  - The deposit way has another provider now than the one the request was signed for: `owner envelope targets another provider; refresh config and sign again`.
  - Anything else that went wrong in the attestor itself: `the attestor could not finish it; sign it again`. Everybody can read the row, so the cause is in the log only.
- **No text names an address.** What the row, its stages, a container's report, an event or an answer of 500 and more says goes out without hosts, IP addresses and URLs; the log keeps them.
- **Where to read it.** `last_provision_error` has the words and `last_provision_error_at` their time, in the owner's list (`GET /deployments?owner=`) and in `GET /deployment/{seal_id}`.

## The table
"Stop, then X" means: stop first, and record X only after the stop succeeded. If the stop fails, the row is kept, with a warning, and the path retries on its next pass.

- **"A warning"** means the row's warning field holds the sentence, so the console shows it. A `ContainerWarning` event is published when the sentence changes, not on every pass. A log line alone is not a warning.
- **"Deadline 5 minutes ahead"** writes only `provision_deadline`, on the condition that the row is still Submitted with the deadline and reason the pass read. It keeps the recorded refusal and `start_seen_at`.
- **A new boot attempt** (a start, resume, reset, retry, deploy or transfer arming a new deadline) clears the recorded refusal. Nothing else does: not the 5-minute extension, not settling an abandoned stage.
- **A failed stop keeps every clock**, the owner's stop included. For StartStuck the mark stays, so the next pass tries again at once. A pass that sees Running, StartPending, Draining, Down, Missing, Crashed or Broken clears it, in the sweep and the deadline alike.
- **Settling an abandoned stage** keeps `provision_timeout_reason`, `start_seen_at` and the refusal, unless it records a failed identity, which ends the boot. It is not a new boot attempt.

| View | Heartbeat sweep (Confirmed, heartbeat stale) | Provision deadline (Submitted, past the deadline) | Owner's stop (any stage) |
|---|---|---|---|
| Running | Probe `/healthz`. If it answers, keep, with a warning. If not: stop, then Stopped "the agent stopped answering". | Stop, then: for a start of an existing sandbox, Stopped `resume_not_started`; for a new deploy, Failed "provision timeout", or "the agent never reported that it runs" once its container has provisioned. | Stop, then Stopped. |
| StartPending | Keep, with a warning "the provider is restarting it". | Keep Submitted; set the deadline 5 minutes ahead. | Stop, then Stopped. |
| StartStuck | Under 30 minutes: keep. At 30 minutes: stop, then Stopped "the provider never finished starting it". | Under 30 minutes: keep Submitted, deadline 5 minutes ahead. At 30 minutes: as Running. | Stop, then Stopped. |
| Draining | Stopped "stopped by the provider", no call. | As Down. | Stopped, no call. |
| Down | Stopped "stopped by the provider", no call. | For a start of an existing sandbox, Stopped `resume_not_started`; for a new deploy, Failed "provision timeout". | Stopped, no call. |
| Missing | Failed "the sandbox is gone". | Failed "the sandbox is gone". | Failed "the sandbox is gone", no call. |
| Crashed | Stopped "the sandbox failed; start the agent again", no call. | For a start of an existing sandbox, Stopped `resume_not_started`, and the row says `start refused: the sandbox failed while it started; …`. For a new deploy as Broken. | Stopped, no call. |
| Broken | Failed. The sandbox stays. | Failed. The sandbox stays, unless it was made for this boot and the agent never came up in it: then it is deleted if `error` or `build_failed`. | Failed, no call. |
| Unknown | Keep, with a warning. | Keep Submitted; set the deadline 5 minutes ahead, with a warning. | Call stop. If the call succeeds, Stopped. If it fails, the job fails with its reason. |

- **An owner's stop on the account way is sent at once**, whatever the view is: the last column is the deposit way's. The broker takes every stop on (200 and 202 both count), and the row is Stopped. Only after a refusal is the state read, and the outcome is then as for a failed call below: a stop that nobody took on is not recorded as Stopped. A 404 gives Failed "the sandbox is gone".
- **An owner's stop never ends silently.**
  - The no-call views write their outcome on every stage, a Stopped row included: Draining, Down and Crashed give Stopped, Missing and Broken give Failed.
  - When the stop call fails, the provider is read again:
    - Draining, Down or Crashed: Stopped, and the job succeeds;
    - Missing: Failed "the sandbox is gone";
    - Broken: Failed;
    - anything else: the job fails with the call's reason, and the console shows "Couldn't stop".
  - When the conditional write misses because the row changed, the job publishes the row's current state, never `Ok` with nothing.
- **A stop pressed during a reset** waits for the reset and was signed for the old sandbox. On the account way it stops the one the reset made, because it means the agent. On the deposit way the provider takes a signature for the sandbox it names only: the stop is refused, the row says so, and the owner signs a new one.
- **The deadline runs until the agent reports that it runs.** A start, reset or deploy arms it 5 minutes ahead. The first accepted `/provision` of a boot moves it to 30 minutes ahead; a container that restarts and provisions again under the same boot does not move it. A `starting` report keeps it; every other report clears it.
- **A Submitted row always has a deadline.** One without (earlier releases cleared it at the first `/provision`) gets one at the next pass: 30 minutes ahead when its container has provisioned, else 5. When its agent has reported before, the outcome is Stopped `resume_not_started`. A container from before AgentDNA 0.4 cannot report, so its row gets none.
- **A Submitted row past its deadline without a sandbox** means that its worker stopped during the create. While a created sandbox is still waiting to be recorded, the deadline moves 5 minutes ahead. Otherwise the row becomes Failed "no sandbox was created for it" and its boot ends, so a sandbox that turns up later is deleted.
- **A created sandbox that is recorded after the deadline ended its row** is kept: the row becomes Submitted again with a deadline 5 minutes ahead.
- **A start of an existing sandbox** (resume, or start after a stop) arms `provision_timeout_reason = resume_not_started` with its deadline. A new deploy arms it empty. Every write of a deadline sets both values.
- **A start waits for the stop before it.** The provider refuses to start a sandbox that is still stopping. When the row was stopped less than 20 seconds ago, or still says that the agent runs, the start looks at the sandbox first: while it is stopping, every 250 ms, for 12 seconds at the most. Only then does the boot get checked, the row become Submitted and the start go out, so a boot that ended meanwhile is refused, and an attestor that stops during the wait leaves a row that can be started again. A sandbox that is not stopping, that is missing or that cannot be read is not waited for. The start itself has 60 seconds for its answer.
- **A stopped row whose container reports later** is accepted only through an owner start. A Submitted row accepts a container that reports, as today.
- **A row whose container cannot report** (no `container_pubkey`, a boot from before tickets) is not judged by the heartbeat sweep. The deadline and the owner's stop apply to it as to any row.
- **The re-read leaves a short window** between the re-read and the stop call. A heartbeat that lands in it still has its sandbox stopped. The write after the stop then misses, and the next pass sees Down and records Stopped "stopped by the provider".
- **A reset or retry that replaces the sandbox** reads the provider first. It stops the old sandbox only when the view is Running, StartPending, StartStuck or Unknown. If that stop fails, the reset fails with the reason and keeps the row. For Draining, Down, Missing, Crashed and Broken it goes on without a stop call. Onto the account way, the reset looks before it stops: the request must still fit and be unspent, be valid for at least 45 more seconds, and a ready provider must be able to host the agent among those the payer named — otherwise nothing is stopped, no new ticket is minted, and the row keeps its stage and sandbox besides the reason (`reset refused: …` in the row's warning), and a start still works. After the stop, when the create certainly made nothing (a broker refusal below 500; 503 `create_failed`, `account_unavailable` or `registry_unavailable`; on the deposit way the provider's 503 that it has no room or that its disk is nearly full; or a request that was not sent), and the old sandbox itself held the agent's boot ticket, for the same owner, and is still at its provider, that ticket counts again, whoever of owner and operators had started it: the row becomes Stopped `reset refused: <the refusal>` and an owner start brings the old sandbox back to Submitted. When the outcome is not known (504, another 5xx, no answer), everything stays as before: failed, and only a new reset helps.

## The other paths
- **A container's `error` report.** sealed sends it when the agent cannot run (bootstrap, harness choice, the supervisor out of retries); a failed data commit is a `warning`, never an `error`. The report starts the sweep's stop: stop, then Stopped "the agent reported an error: <detail>", so a plain start can try again with its data. If the stop fails, the row keeps its stage with the detail as its warning, and the next report or sweep pass tries again.
- **The public `/probe`** uses `ProviderView::of`. It never stops anything. It records only what the provider reports as not running: Draining, Down or Crashed give Stopped, Missing gives Failed "the sandbox is gone", Broken gives Failed. Every other view changes nothing.
- **A refused `/provision`** (401 or 403 for the authorized boot) records the refusal on the row as its warning and keeps the row Submitted. The deadline then decides by the table, and its Failed or Stopped outcome becomes Failed "<the refusal>", because a plain start would be refused again.
- **A check once after every start of the worker** covers what earlier releases can have left running: a Failed or not started row that holds a sandbox, and a running row whose boot is switched off (a transfer that was not finished). The provider is read for each. A sandbox it reports running or starting is stopped, not deleted; the running row becomes Stopped "its start was no longer authorized".
  - A container that may still report is given 30 minutes from the last change of its row.
  - A container from before AgentDNA 0.4 cannot report. It is stopped only when its `/healthz` does not answer.
  - A sandbox that cannot be read or stopped is tried again a minute later.
- **The reaper** deletes every sandbox on the teardown list, each minute until the provider confirms it. While the provider refuses the delete, it stops the sandbox. It never deletes a sandbox that a row still holds. The list is filled by a failed deploy, a reset or retry that replaced a sandbox, a transfer, and an operator change, each in the transaction that takes the sandbox off its row (a replaced sandbox: right after its successor is recorded).

## The identity
An agent's identity is complete when its data is stored and its mint is confirmed. Its first data counts as stored once the attestor keeps it ("First data", below).
- **What the row itself proves counts more than what a step reported.**
  - An agent id is read only from chain, so a row that has one is minted.
  - A container reports that it runs only after it has read the mint and every data entry. So the data of a running agent is stored, whatever its upload reported, and it is minted; while its id is not recorded, the mint is open and is looked up on chain.
- **The storage network decides when the row cannot.** When the upload was not confirmed and no encrypted copy is left, the storage index is asked for every entry the chain names. All there: the data is stored. One missing: the job ends with "its data is not in storage now and no copy is left", nothing is created, and the next try asks again. No answer: nothing changes, and a `ContainerWarning` event says why.
- **A failed identity holds no sandbox.** The write that records Failed for storage or mint takes the sandbox off the row, ends its boot, clears the deadline, sets the container to not started, and puts the sandbox on the teardown list, all in one transaction. Its container can neither provision nor report any more.
  - One exception: a row whose agent has reported before keeps its sandbox, because the row alone cannot tell whether that agent ever ran. Only rows of earlier releases can be in that state. A plain start completes the identity and uses the same sandbox again; a reset or retry replaces it.
- **Every start by the owner completes the identity first.** `/start`, `/retry` and `/reset` store the data again from the encrypted copy, look the mint up on chain, mint again if there is none, and only then start or create the sandbox. The encrypted copy is dropped only after both steps are confirmed and the card is published.
  - A start by an operator or by a record is refused while the identity is not complete: only the owner's wallet finishes a deploy.
  - An agent that was never minted and has no copy left cannot be repaired. The reason says so, and the agent has to be created again.
- **No step stays open without a job.** When a deploy, clone, retry or reset ends early, by an error or because its worker stopped, a step that had not ended becomes Failed. A job that cannot write that is left to the job reaper, which repeats it. A start that is cut off leaves its step open, and the next start, reset or retry goes on with it.
- **A mint that was sent stays Submitted until the chain answers.** The indexer records the agent id when it sees the mint. A mint still open after 10 minutes is looked up:
  - the agent is on chain: confirmed;
  - the transaction reverted: Failed;
  - the chain no longer knows the transaction: Failed, and a retry sends it again.

  An owner's try within those 10 minutes waits up to a minute for the receipt and does not send a second mint. A verdict is written only while the row still holds the transaction it is about. A mint that reverts because an earlier one landed after all counts as minted.
- **An agent that runs without a published card** (its deploy ended between the mint and the card) gets its card 2 minutes after its identity was confirmed; one that does not run gets it too, within a day of its mint. The mint names the card, so a first one (name, description and picture, no agent number yet) is written beside it: whoever reads the address when the mint appears finds a card.
- **Each minute** the attestor applies these rules to every row, so rows of earlier releases are corrected too. The lookups on chain run apart from the passes over sandboxes, so a chain that does not answer holds up neither a stop nor a delete.

## First data
What an owner gives an agent at the deploy (persona, skills) is encrypted and written into the table `first_data`. The deploy goes on at once: the mint is sent, and as soon as it is sent the sandbox is created. The storage gets the data afterwards.
- **`crates/worker/src/uploads.rs` brings it there**, apart from the jobs, four files at a time and only once the agent is minted. For each file it asks the storage index and the storage nodes first. If neither has the file, it registers it with one transaction of the attestor's wallet, waits until the nodes know of it, uploads the content, and waits until the index serves it.
- **A file is paid for once.** The transaction is noted in the row before it is sent. One that waits for its block is waited for; one whose fate nobody knows is looked for during two minutes before another is sent.
- **It is tried until it works:** after 5 seconds, then 15, 45, up to every 10 minutes. The row has the last reason (`last_error`). After an hour the worker logs an error at every try: until the file is in the storage, only the attestor's database has it.
- **Meanwhile the attestor serves it.** `/provision` names the files (`first_data`) and `GET /first-data/<root>` hands them out, to the agent and to its clones. So a start, a reset and a clone do not wait for the storage. sealed checks what it gets against the hash on chain.
- **A row goes** a day after the storage has the file, and after 30 days when no agent came of the deploy. A later try of that deploy keeps the data again.

## Files read ahead
The files of an agent with a storage account of its own are in 0G Storage v2, and a new container needs all of them. The attestor reads them for the container. It keeps them in memory, encrypted to the agent as they are in the storage.
- **When it begins:** when it accepts a reset, or a start that makes a new sandbox. In two cases it waits until the container asks: no container has fetched its files since the attestor started, or this agent's last one did not (its sealed version reads the storage itself). Both are kept in memory only.
- **The container asks for them in one request.** `/provision` says `files_ahead: true`, and `POST /agent/files` hands the files out in the order in which they are ready. Only the container of the current boot gets them: it signs with its agentSeal over the status token of that boot.
- **It only saves time.** The container checks each file against its hash. A file that is missing or wrong, and every file after a restart of the attestor, it reads from the storage itself.
- **The limits:** 128 MiB for all agents together, 32 files of one agent at a time, 3 minutes. An agent that does not fit is not read ahead.

## Known limits
- A create that the provider accepted, but whose answer never reached the attestor, leaves a sandbox nobody knows. The window is the time between the provider's answer and the record of it. Its container never gets the agent's key. Ending it needs a list of sandboxes by agent from the provider.
- The owner's signed request is valid for a few minutes (3 in the SDK). A reset or start that first had to store data or mint can outlive it. The identity is complete then, and the owner sends the request again.

## Where this is written
- This document is the attestor's own description of the rule; the shared contract `docs/delegations.md` (and zh) only points to it, so changes to the sweep do not change the contract files.

---

# 认证器：何时停止一个沙箱，以及数据库行记录什么

沙箱运行期间由所有者付费。有六条路径会把最终阶段（Stopped 或 Failed）写入一行：
- **心跳清扫**：运行中的行，其 agent 停止上报；
- **供应截止期**：处于 Submitted 的行，其容器从未上报；
- **所有者的停止；**
- **容器的 `error` 上报；**
- **公开的 `/probe`；**
- **被拒绝的 `/provision`。**

六条路径遵循同一条规则。前三条遵循下表；后三条见"其他路径"。

## 规则

- **一行只有两种情况会被写成 Stopped 或 Failed：**
  - provider 报告该沙箱不在运行（即下文的 Draining、Down、Missing、Crashed
    或 Broken）；
  - 对它的停止调用刚刚成功。
- **对 provider 报告运行中或正在启动的沙箱，任何放弃它的路径都要先停止它。**
  - 停止失败，或 provider 无法读取时，行保持其阶段不变。
  - 发布一条警告，该路径在下一次经过时重试；其计时不会重置。
- **清扫或截止期在每次停止之前都会重新读取该行。** 只有当该行自本次
  经过读取以来未变化时才执行停止：
  - 阶段相同，且沙箱 id 相同；
  - 对清扫，心跳仍然过期；
  - 对截止期，该行仍然是超过截止期的 Submitted。

  停止之后的写入携带相同的条件。
- **这些路径都不删除 agent 运行过的沙箱。** 它的磁盘是 agent 尚未保存的内容的
  唯一副本，provider 报告 `error` 时也一样。重置或重试用新沙箱替换它时才会删除
  它，转移时也会。只有截止期会删除沙箱，而且只删除 `error` 或 `build_failed`、
  为失败的这次启动新建、agent 从未在其中起来过的沙箱：该行没有
  `provision_timeout_reason`，沙箱持有这次启动的当前票据，agent 既没有取过密钥，
  也没有从中上报过。重置或重试中途断掉时，该行仍然指向旧沙箱，旧沙箱持有的是
  之前的票据，因此保留。不再被任何行持有的沙箱由回收器删除（见"其他路径"）。

## provider 的视图

只有一个分类器，`ProviderView::of(state, desired_state)`，三条路径共用。

| 视图 | provider 状态 |
|---|---|
| Running | `started`，desired 不是 `stopped`、`archived` 或 `destroyed` |
| StartPending | 启动中状态且 desired 为 `started`；或 `stopped`、`stopping`、`archived`、`archiving` 且 desired 为 `started` |
| StartStuck | 启动中状态且没有 desired |
| Draining | `started` 或任意启动中状态，desired 为 `stopped` 或 `archived` |
| Down | `stopped`、`stopping`、`archived` 或 `archiving`，desired 不是 `started` |
| Missing | provider 回答 404 |
| Crashed | `error`，desired 不是 `destroyed` |
| Broken | `build_failed`、`destroyed`、`destroying`，或 desired 为 `destroyed` |
| Unknown | 查询失败、没有沙箱 id，或上表未列出的状态 |

启动中状态包括 `starting`、`restoring`、`creating`、`pulling_snapshot`、
`pending_build`、`building_snapshot` 和 `pending`。

**出错（Crashed）的沙箱里还有 agent 的磁盘，再启动一次可以把它带回来。** 所以它的
agent 算作睡着，所有者看到的是启动。只有 provider 以 400 拒绝这次启动时（不是忙，也
不是缺什么，而是这个沙箱启动不了），该行才变为 Failed，剩下的办法是重置。

## 启动时限

- 被看到处于 StartStuck 的沙箱有 30 分钟。
- 清扫或截止期第一次看到它的那次经过，把 `start_seen_at` 写入该行，
  使用 worker 的时钟。
- `start_seen_at` 在以下情况清除：
  - 一次经过看到 Running、StartPending、Draining、Down、Missing、Crashed
    或 Broken 时。Unknown 保留它，因此无法访问的 provider 不能重启计时；
  - 每次所有者的启动（包括什么都没改变的）、每次成功的所有者停止、每次重置
    和每次转移。失败的停止保留它，所有者的停止也不例外；
  - 新部署时；
  - 结束时限的停止成功且行被记录之后。
- StartPending 没有时限：provider 正在处理启动，所有者可以停止它。

## 队列

- **停止有自己的一条车道。** worker 在同时执行的其他作业（最多十六个）
  之外，同时最多取走八个停止，因此 provider 在别人的创建上慢，挡不住
  任何人的停止。挂起的八个停止既挡不住创建，也挡不住第九个停止超过其中
  一个到达自身上限所用的时间。
- **收到停机信号的 worker 把手里的做完。** SIGTERM 之后它不再领新作业，
  正在执行的都结束后退出；`docker-compose.yml` 给它一分钟。更久的作业被
  中断，交给回收器。
- **同一 agent 的请求保持先后。** 一个作业只有在同一 agent 没有更早
  的作业仍在等待且尚可运行、或正带着最近 60 秒内的存活信号运行时才会
  被取走；运行中却没有存活信号的作业视为已死，交给回收器。被取走的
  停止会作废同一 agent 等待中的启动、重置与重试（错误 `superseded by
  a later stop`）：停止是它之前那些请求的最后一句话。
- **被丢弃的请求不会无声消失。** 轮到之前就已过期的启动、停止或重置
  会写入该 agent 的行并对外发布 `start|stop|reset refused: the
  request ran out before its turn came; sign it again`；但同一 agent
  已有更晚的请求在等、在跑或已完成的除外——出售时排入的拆卸就是这样
  一个更晚的作业，因此被丢弃在出售之后的停止什么都不说。回收器每
  15 秒运行一次，这句话 15 秒内就会到。到达两次的请求只留日志，由它的
  第一份开口；已不再是该 agent 所有者或运营者的签名也一样。
- **失败的请求会说明原因。** 启动、停止或重置结束了、却没有改变该
  agent 的行，原因就以同样的形式写进去：
  `start|stop|reset refused: <原因>`。
  - 链没有应答：1 秒后再问一次，再过 3 秒又问一次，仍无应答就写 `the
    chain did not answer; sign it again`。调用被 revert 也是应答，不再
    重问。
  - 沙盒由 0G 账户经 sandbox broker 付费，而连不上这个 broker：写 `the
    sandbox broker is not available right now; try again`。
  - 处理到一半认证器重启了，或者作业崩溃了：5 分钟后写 `the attestor
    was restarted while it was at it; sign it again`；重置则写 `the
    attestor was restarted while it was at it; look at the agent and
    reset it again`。
  - 认证器自己出了别的错：`the attestor could not finish it; sign it
    again`。这一行谁都能读，所以真正的原因只写在日志里。
- **在哪里看。** `last_provision_error` 是这句话，
  `last_provision_error_at` 是写下它的时间；所有者的列表
  （`GET /deployments?owner=`）和 `GET /deployment/{seal_id}` 里都有。

## 表

"先停止，再 X" 的意思是：先停止，只有停止成功后才记录 X。停止失败时
保留该行，给出一条警告，该路径在下一次经过时重试。

- **"给出一条警告"** 指该行的警告字段保存这句话，因此控制台会显示它。
  句子变化时发布一次 `ContainerWarning` 事件，而不是每次经过都发。只留
  一条日志不算警告。
- **"截止时间顺延 5 分钟"** 只写入 `provision_deadline`，条件是该行仍然
  是本次经过读取时那个带着相同截止期与原因的 Submitted。它保留已记录的
  拒绝和 `start_seen_at`。
- **新的启动尝试**（设置新截止期的启动、恢复、重置、重试、部署或转移）
  清除已记录的拒绝。其他任何情况都不清除：既不是顺延 5 分钟，也不是处
  理一个被遗弃的阶段。
- **失败的停止保留所有计时**，所有者的停止也不例外。对 StartStuck 标记保
  留，因此下一次经过立即重试。看到 Running、StartPending、Draining、Down、
  Missing、Crashed 或 Broken 的经过会清除它，清扫和截止期一样。
- **处理一个被遗弃的阶段**保留 `provision_timeout_reason`、`start_seen_at`
  和拒绝原因，除非它记录了身份失败（那会结束该次启动）。它不是新的启动尝试。

| 视图 | 心跳清扫（Confirmed，心跳过期） | 供应截止期（Submitted，超过截止期） | 所有者的停止（任意阶段） |
|---|---|---|---|
| Running | 探测 `/healthz`。有应答则保留，并给出警告。无应答：先停止，再记录 Stopped "the agent stopped answering"。 | 先停止，再：对已有沙箱的启动，记录 Stopped `resume_not_started`；对新部署，记录 Failed "provision timeout"，容器已经 `/provision` 过的则记录 "the agent never reported that it runs"。 | 先停止，再记录 Stopped。 |
| StartPending | 保留，并给出警告 "the provider is restarting it"。 | 保持 Submitted；截止时间顺延 5 分钟。 | 先停止，再记录 Stopped。 |
| StartStuck | 30 分钟以内：保留。满 30 分钟：先停止，再记录 Stopped "the provider never finished starting it"。 | 30 分钟以内：保持 Submitted，截止时间顺延 5 分钟。满 30 分钟：按 Running 处理。 | 先停止，再记录 Stopped。 |
| Draining | 记录 Stopped "stopped by the provider"，不调用。 | 按 Down 处理。 | 记录 Stopped，不调用。 |
| Down | 记录 Stopped "stopped by the provider"，不调用。 | 对已有沙箱的启动，记录 Stopped `resume_not_started`；对新部署，记录 Failed "provision timeout"。 | 记录 Stopped，不调用。 |
| Missing | 记录 Failed "the sandbox is gone"。 | 记录 Failed "the sandbox is gone"。 | 记录 Failed "the sandbox is gone"，不调用。 |
| Crashed | 记录 Stopped "the sandbox failed; start the agent again"，不调用。 | 对已有沙箱的启动，记录 Stopped `resume_not_started`，行里写明 `start refused: the sandbox failed while it started; …`；对新部署，按 Broken 处理。 | 记录 Stopped，不调用。 |
| Broken | 记录 Failed。沙箱保留。 | 记录 Failed。沙箱保留；只有为这次启动新建、agent 从未在其中起来过的，若为 `error` 或 `build_failed` 则删除。 | 记录 Failed，不调用。 |
| Unknown | 保留，并给出警告。 | 保持 Submitted；截止时间顺延 5 分钟，并给出警告。 | 调用停止。成功则记录 Stopped；失败则该作业以其原因失败。 |

- **账户路径上，所有者的停止立即发出**，无论视图是什么：表的最后一列只适用于
  押金路径。broker 会接下每个停止（200 和 202 都算），该行记录为 Stopped。只有
  被拒绝之后才读取沙箱的状态，结果与下面"停止调用失败"相同：没有人接下的停止
  不会被记录为 Stopped。404 记录 Failed "the sandbox is gone"。
- **所有者的停止从不无声结束。**
  - 不做调用的视图在任何阶段都写下它们的结果，Stopped 的行也不例外：
    Draining、Down 和 Crashed 给出 Stopped，Missing 和 Broken 给出 Failed。
  - 停止调用失败时，重新读取 provider：
    - Draining、Down 或 Crashed：记录 Stopped，作业成功；
    - Missing：记录 Failed "the sandbox is gone"；
    - Broken：记录 Failed；
    - 其他情况：作业以调用的原因失败，控制台显示 "Couldn't stop"。
  - 条件写入因该行已变化而落空时，作业发布该行的当前状态，绝不以 `Ok`
    无声结束。
- **重置进行中按下的停止**要等重置结束，而它签的是旧沙箱。在账户路径上，它
  停止重置新建的那个沙箱，因为它要停的是这个 agent。在押金路径上，provider
  只认签名里写明的那个沙箱：这次停止被拒绝，原因写进该行，由所有者重新签名。
- **截止期一直计到 agent 上报它在运行。** 启动、重置或部署把它设在 5 分钟之
  后；一次启动里第一个被接受的 `/provision` 把它移到 30 分钟之后，容器在同一次
  启动里重启并再次 `/provision` 不会再移动它。`starting` 上报保留它，其他上报
  清除它。
- **Submitted 的行总有截止期。**没有截止期的行（早先版本在第一次 `/provision` 时把它
  清掉了）在下一次经过时补上：容器已经 `/provision` 过的，设在 30 分钟之后；否则设在
  5 分钟之后。agent 过去上报过的，结果记为 Stopped `resume_not_started`。AgentDNA 0.4
  之前的容器无法上报，它的行不补截止期。
- **超过截止期、却没有沙箱的 Submitted 行**，说明 worker 在创建途中停了。如果
  已创建的沙箱还在等待记录，截止期顺延 5 分钟；否则该行变为 Failed "no sandbox
  was created for it"，这次启动随之结束，之后才出现的沙箱会被删除。
- **截止期结束该行之后才记录下来的沙箱**会保留：该行回到 Submitted，截止期重新
  设在 5 分钟之后。
- **对已有沙箱的启动**（恢复，或停止后的再启动）连同其截止期设置
  `provision_timeout_reason = resume_not_started`。新部署设置为空。截止
  期的每次写入都同时写入这两个值。
- **启动会等它前面的停止。** 沙箱还在停的时候，provider 拒绝启动它。该行是
  不到 20 秒前停止的，或仍写着 agent 在运行，启动就先看一眼沙箱：还在停就每
  250 ms 看一次，最多 12 秒。之后才核对启动资格、把该行改为 Submitted 并发出
  启动：所以等待期间作废的资格会被拒绝，attestor 若在等待中停掉，该行仍可
  再次启动。沙箱没有在停、不存在或读不到时不等。启动请求本身最多等 60 秒
  的回答。
- **已停止行之后才上报的容器**只有通过所有者的启动才会被接受。Submitted
  的行像现在一样接受上报的容器。
- **无法上报的容器所在的行**（没有 `container_pubkey`，启动票据出现之前的
  启动）不由心跳清扫判断。截止期和所有者的停止对它的适用与任何行相同。
- **重新读取留下一个短窗口**，位于重新读取与停止调用之间。落在其中的
  心跳仍会使其沙箱被停止。随后的写入落空，下一次经过看到 Down 并记录
  Stopped "stopped by the provider"。
- **替换沙箱的重置或重试**先读取 provider。只有视图为 Running、
  StartPending、StartStuck 或 Unknown 时才停止旧沙箱。该停止失败时，重置
  以其原因失败并保留该行。对 Draining、Down、Missing、Crashed 和 Broken，不做停
  止调用直接继续。在账户路径上，重置在停止之前先看：请求仍须完好且未
  用过、还剩至少 45 秒有效期，且在付款人点名的 provider 里有一个就绪的
  能托管该 agent——否则什么也不停止，不铸造新票据，该行除了原因
  （行警告里的 `reset refused: …`）之外保持原阶段与原沙箱，启动仍然有
  效。停止之后，若创建确实什么都没做成（broker 回了 500 以下的拒绝，
  503 `create_failed`、`account_unavailable`、`registry_unavailable`；押金路径上
  provider 回 503 说没有位置或磁盘快满；或请求根本没发出），而旧沙箱自己持有该 agent 的启动票据、所有者没
  变、也仍在它的 provider 那里，那么不管当初是所有者还是运营者启动的，
  那张票据都重新算数：行变为
  Stopped `reset refused: <拒绝原因>`，所有者的一次启动把旧沙箱带回
  Submitted。结果未知时（504、其他 5xx、没有应答），一切照旧：失败，
  只有一条新重置能解决。

## 其他路径

- **容器的 `error` 上报。** agent 无法运行时（bootstrap、harness 选择、
  supervisor 重试耗尽）sealed 发送它；数据提交失败是 `warning`，绝不是
  `error`。该上报启动清扫的停止：先停止，再记录 Stopped "the agent
  reported an error: <细节>"，因此普通的启动可以带着它的数据再试。停止
  失败时，行保持其阶段，细节作为它的警告，下一次上报或清扫经过会重试。
- **公开的 `/probe`** 使用 `ProviderView::of`。它从不停止任何东西，只记录
  provider 报告为不在运行的状态：Draining、Down 和 Crashed 给出 Stopped，Missing
  给出 Failed "the sandbox is gone"，Broken 给出 Failed。其余视图不改变
  任何东西。
- **被拒绝的 `/provision`**（对已授权启动的 401 或 403）把拒绝原因作为该
  行的警告记录下来，并保持 Submitted。截止期随后按表决定，其 Failed 或
  Stopped 的结果变为 Failed "<拒绝原因>"，因为普通启动会再次被拒绝。
- **worker 每次启动之后检查一次**早先版本可能留下、仍在运行的沙箱：持有沙箱的 Failed
  行或未启动行，以及启动授权已关闭、却仍记为运行中的行（没做完的转移）。逐个读取
  provider：报告运行中或正在启动的沙箱会被停止，不删除；那条运行中的行变为 Stopped
  "its start was no longer authorized"。
  - 还可能上报的容器，从该行最后一次变化起给它 30 分钟。
  - AgentDNA 0.4 之前的容器无法上报，只有在它的 `/healthz` 没有应答时才停止。
  - 读不到或停不掉的，一分钟后再试。
- **回收器**每分钟删除待删除列表里的每个沙箱，直到 provider 确认。provider 拒绝
  删除期间，它先把沙箱停掉。它从不删除仍被某一行持有的沙箱。进入列表的有：失败
  的部署、重置或重试换下的沙箱、转移、operator 变更；都在把沙箱从行上解绑的同一
  个事务里写入（被换下的沙箱：在新沙箱记录之后立即写入）。

## 身份

数据已存好、铸造已确认，agent 的身份才算完整。它的第一份数据，认证器保管起来就算存好（见下面的
"第一份数据"）。

- **行本身能证明的，优先于某一步的报告。**
  - agent id 只从链上读取，所以有 id 的行就是已铸造。
  - 容器读到铸造结果和每一份数据之后，才会上报自己在运行。所以正在运行的 agent，
    数据一定已存好，不管上传当时报告了什么；它也一定已经铸造，只是 id 还没记录时，
    铸造保持未结束，到链上去查。
- **行本身说明不了时，由存储网络决定。**上传没有确认、加密副本也已经不在时，按链上列
  出的每一份数据去问存储索引。都在：数据已存好。缺一份：作业以 "its data is not in
  storage now and no copy is left" 结束，不创建任何东西，下一次再试时重新去问。没有
  回答：什么都不改变，由一个 `ContainerWarning` 事件说明原因。
- **身份失败的行不持有沙箱。** 记录存储或铸造 Failed 的那次写入，在同一个事务里把
  沙箱从该行解绑、结束它的启动、清除截止期、把容器设为未启动，并把沙箱放进待删除
  列表。它的容器从此既不能 `/provision` 也不能上报。
  - 一个例外：agent 过去上报过的行保留它的沙箱，因为只看这一行无法判断它是否真的运行
    过。只有早先版本留下的行会是这种状态。普通启动会补完身份并继续使用同一个沙箱；重置
    或重试会换掉它。
- **所有者每次启动之前，先把身份补完整。** `/start`、`/retry` 和 `/reset`，都会用加密副本重
  新存数据、到链上查铸造结果、没有就重新铸造，然后才启动或创建沙箱。只有两步都确认、名
  片也发布之后，才丢弃加密副本。
  - 身份不完整时，operator 或授权记录发起的启动会被拒绝：只有所有者的钱包能补完部署。
  - 从未铸造、也没有副本的 agent 无法修复。原因里会写明，需要重新创建 agent。
- **没有作业在跑，就没有悬着的步骤。** 部署、克隆、重试或重置提前结束时（出错，或
  worker 停了），还没结束的步骤变为 Failed。写不进去的作业留给作业回收器重复处理。
  中途被打断的启动会留下一个没结束的步骤，下一次启动、重置或重试接着做完。
- **已发出的铸造保持 Submitted，直到链上给出结果。** 索引器看到铸造时记录 agent
  id。10 分钟后仍未结束的铸造会去链上查：
  - agent 已在链上：确认；
  - 交易被回滚：记为 Failed；
  - 链上已经不认识这笔交易：记为 Failed，重试会重新发送。

  在这 10 分钟之内，所有者的重试最多等一分钟回执，不发第二笔铸造。只有当该行仍记着那笔
  交易时，才写入对它的结论。因为前一笔其实已经上链而被回滚的铸造，算作已铸造。
- **正在运行、却没有发布名片的 agent**（部署在铸造与名片之间结束），在身份确认 2 分钟
  之后补发名片；没在运行的，铸造后一天之内也补发。铸造时就写明了名片的地址，所以同时先写一张（名字、
  描述和头像，还没有 agent 编号）：看到铸造就去读地址的人，读得到名片。
- **每分钟**都对所有行应用这些规则，因此早先版本留下的行也会被纠正。链上查询与沙箱的各
  次经过分开运行，链没有回答时，既不耽误停止，也不耽误删除。

## 第一份数据

所有者在部署时交给 agent 的内容（人设、技能）加密后写进表 `first_data`，部署随即继续：发出铸造，
铸造一发出就创建沙箱。数据之后再送进存储。
- **由 `crates/worker/src/uploads.rs` 送去**，与作业分开，同时四个文件，而且只在 agent 铸造之后。
  每个文件先问存储索引和存储节点；都没有时，用认证器钱包的一笔交易登记它，等节点知道它，上传内容，
  再等到索引能提供它。
- **一个文件只付一次钱。** 交易发出之前先记在行里。还没进区块的就等着；不知道结果的，先找两分钟，
  然后才发另一笔。
- **一直试到成功：** 隔 5 秒，再隔 15、45 秒，最长每 10 分钟一次。行里有最近一次的原因
  （`last_error`）。一小时后 worker 每试一次记一条错误：文件进入存储之前，只有认证器的数据库里有它。
- **这期间由认证器提供。** `/provision` 列出这些文件（`first_data`），`GET /first-data/<root>` 把它们
  交给这个 agent 和它的克隆。所以启动、重置和克隆都不等存储。sealed 按链上的哈希核对拿到的内容。
- **行的去留：** 存储能提供这个文件一天后删除；部署最终没有产生 agent 的，30 天后删除，之后再重试那次部署会重新保管。

## 提前读好的文件

有自己存储账户的 agent，文件都在 0G Storage v2 里，新容器需要其中的每一个。认证器替容器读这些文件，
放在内存里；内容和存储里一样，是加密给这个 agent 的。
- **什么时候开始读：** 一接受重置（或会新建沙箱的启动）就开始。两种情况等容器来要才读：认证器启动之后还没有
  任何容器来取过；或者这个 agent 上一次的容器没有来取（那个版本的 sealed 自己去存储读）。这两样只记在内存里。
- **容器用一次请求取走。** `/provision` 回答 `files_ahead: true`，`POST /agent/files` 按读好的先后
  交出文件。只有当前这次启动的容器拿得到：它用 agentSeal 对这次启动的状态令牌签名。
- **它只省时间。** 容器按哈希核对每个文件。缺的、不对的，以及认证器重启之后的全部文件，容器自己去存储读。
- **上限：** 所有 agent 合计 128 MiB，一个 agent 同时读 32 个，保留 3 分钟。放不下的 agent 不提前读。

## 已知局限

- provider 接受了创建、但它的回答没有到达认证器时，会留下一个谁都不知道的沙箱。这个
  窗口是从 provider 回答到认证器记录之间的时间。它的容器永远拿不到 agent 的密钥。要
  清理它，需要 provider 提供按 agent 列出沙箱的接口。
- 所有者签名的请求只在几分钟内有效（SDK 为 3 分钟）。重置或启动如果先要存数据或铸造，
  可能超过这个时间。这时身份已经补完整，所有者重新发送请求即可。

## 本文的位置

- 本文是认证器对这条规则的自我描述；共享契约 `docs/delegations.md`
  （及中文版）只指向它，因此清扫的变更不再改动契约文件。
