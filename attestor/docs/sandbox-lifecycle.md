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
  - the provider reports the sandbox is not running (Draining, Down, Missing or Broken, below);
  - a stop call for it has just succeeded.
- **A path that gives up on a sandbox the provider reports running or starting stops it first.**
  - If the stop fails, or the provider cannot be read, the row keeps its stage.
  - One warning is published, and the same path tries again on its next pass. Its clocks are not reset.
- **Just before any stop the sweep or the deadline makes, the row is read again.** The stop goes ahead only if the row is unchanged since the pass read it:
  - the same stage and the same sandbox id;
  - for the sweep, the heartbeat is still stale;
  - for the deadline, the row is still Submitted past its deadline.

  The write after the stop carries the same condition.
- **These paths delete only `error` and `build_failed` sandboxes.** Sandboxes that no row holds any more are deleted by the reaper (under "The other paths").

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
| Broken | `error`, `build_failed`, `destroyed`, `destroying`, or desired `destroyed` |
| Unknown | the lookup failed, no sandbox id, or a state not listed here |

The start states are `starting`, `restoring`, `creating`, `pulling_snapshot`, `pending_build`, `building_snapshot` and `pending`.

## The start limit
- A sandbox seen StartStuck gets 30 minutes.
- The first pass of either the sweep or the deadline that sees it stores `start_seen_at` in the row, using the worker's clock.
- `start_seen_at` is cleared:
  - when a pass sees Running, StartPending, Draining, Down, Missing or Broken. Unknown keeps it, so an unreachable provider cannot restart the clock;
  - on every owner start (including one that changes nothing), every owner stop that succeeds, every reset and every transfer. A failed stop, the owner's included, keeps it;
  - on a new deploy;
  - after the stop that ends the limit succeeded and the row was recorded.
- StartPending has no limit: the provider is working on the start, and the owner can stop it.

## The table
"Stop, then X" means: stop first, and record X only after the stop succeeded. If the stop fails, the row is kept, with a warning, and the path retries on its next pass.

- **"A warning"** means the row's warning field holds the sentence, so the console shows it. A `ContainerWarning` event is published when the sentence changes, not on every pass. A log line alone is not a warning.
- **"Deadline 5 minutes ahead"** writes only `provision_deadline`, on the condition that the row is still Submitted with the deadline and reason the pass read. It keeps the recorded refusal and `start_seen_at`.
- **A new boot attempt** (a start, resume, reset, retry, deploy or transfer arming a new deadline) clears the recorded refusal. Nothing else does: not the 5-minute extension, not settling an abandoned stage.
- **A failed stop keeps every clock**, the owner's stop included. For StartStuck the mark stays, so the next pass tries again at once. A pass that sees Running, StartPending, Draining, Down, Missing or Broken clears it, in the sweep and the deadline alike.
- **Settling an abandoned stage** keeps `provision_timeout_reason`, `start_seen_at` and the refusal. It is not a new boot attempt.

| View | Heartbeat sweep (Confirmed, heartbeat stale) | Provision deadline (Submitted, past the deadline) | Owner's stop (any stage) |
|---|---|---|---|
| Running | Probe `/healthz`. If it answers, keep, with a warning. If not: stop, then Stopped "the agent stopped answering". | Stop, then: for a start of an existing sandbox, Stopped `resume_not_started`; for a new deploy, Failed "provision timeout". | Stop, then Stopped. |
| StartPending | Keep, with a warning "the provider is restarting it". | Keep Submitted; set the deadline 5 minutes ahead. | Stop, then Stopped. |
| StartStuck | Under 30 minutes: keep. At 30 minutes: stop, then Stopped "the provider never finished starting it". | Under 30 minutes: keep Submitted, deadline 5 minutes ahead. At 30 minutes: as Running. | Stop, then Stopped. |
| Draining | Stopped "stopped by the provider", no call. | As Down. | Stopped, no call. |
| Down | Stopped "stopped by the provider", no call. | For a start of an existing sandbox, Stopped `resume_not_started`; for a new deploy, Failed "provision timeout". | Stopped, no call. |
| Missing | Failed "the sandbox is gone". | Failed "the sandbox is gone". | Failed "the sandbox is gone", no call. |
| Broken | Failed; delete it if `error` or `build_failed`. | Failed; delete it if `error` or `build_failed`. | Failed, no call. |
| Unknown | Keep, with a warning. | Keep Submitted; set the deadline 5 minutes ahead, with a warning. | Call stop. If the call succeeds, Stopped. If it fails, the job fails with its reason. |

- **An owner's stop never ends silently.**
  - The no-call views write their outcome on every stage, a Stopped row included: Draining and Down give Stopped, Missing and Broken give Failed.
  - When the stop call fails, the provider is read again:
    - Draining or Down: Stopped, and the job succeeds;
    - Missing: Failed "the sandbox is gone";
    - Broken: Failed;
    - anything else: the job fails with the call's reason, and the console shows "Couldn't stop".
  - When the conditional write misses because the row changed, the job publishes the row's current state, never `Ok` with nothing.
- **The deadline runs until the first report.** A start, reset or deploy arms it 5 minutes ahead. An accepted `/provision` moves it to 30 minutes ahead. The first status report clears it.
- **A start of an existing sandbox** (resume, or start after a stop) arms `provision_timeout_reason = resume_not_started` with its deadline. A new deploy arms it empty. Every write of a deadline sets both values.
- **A stopped row whose container reports later** is accepted only through an owner start. A Submitted row accepts a container that reports, as today.
- **A row whose container cannot report** (no `container_pubkey`, a boot from before tickets) is not judged by the heartbeat sweep. The deadline and the owner's stop apply to it as to any row.
- **The re-read leaves a short window** between the re-read and the stop call. A heartbeat that lands in it still has its sandbox stopped. The write after the stop then misses, and the next pass sees Down and records Stopped "stopped by the provider".
- **A reset or retry that replaces the sandbox** reads the provider first. It stops the old sandbox only when the view is Running, StartPending, StartStuck or Unknown. If that stop fails, the reset fails with the reason and keeps the row. For Draining, Down, Missing and Broken it goes on without a stop call.

## The other paths
- **A container's `error` report.** sealed sends it when the agent cannot run (bootstrap, harness choice, the supervisor out of retries); a failed data commit is a `warning`, never an `error`. The report starts the sweep's stop: stop, then Stopped "the agent reported an error: <detail>", so a plain start can try again with its data. If the stop fails, the row keeps its stage with the detail as its warning, and the next report or sweep pass tries again.
- **The public `/probe`** uses `ProviderView::of`. It never stops anything. It records only what the provider reports as not running: Draining or Down give Stopped, Missing gives Failed "the sandbox is gone", Broken gives Failed. Every other view changes nothing.
- **A refused `/provision`** (401 or 403 for the authorized boot) records the refusal on the row as its warning and keeps the row Submitted. The deadline then decides by the table, and its Failed or Stopped outcome becomes Failed "<the refusal>", because a plain start would be refused again.
- **A deploy whose storage or mint failed holds no sandbox.** The write that records Failed for either step does the rest in the same transaction: it takes the sandbox off the row, ends its boot, clears the deadline, sets the container to not started, and puts the sandbox on the teardown list.
  - Its container can neither provision nor report any more, also when the failure lands in the middle of its `/provision`.
  - No boot is prepared for such a row. `/start` and `/reset` answer 409 `identity_failed`. The owner retries the deploy, and the retry creates a new sandbox.
  - A step has failed only when its stage says Failed. A mint whose receipt could not be read stays Submitted, and its sandbox stays with it.
- **The reaper** deletes every sandbox on the teardown list, each minute until the provider confirms it. It never deletes a sandbox that a row still holds. Each pass first takes the sandbox off every row whose storage or mint is Failed, which covers rows of earlier releases.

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
  - provider 报告该沙箱不在运行（即下文的 Draining、Down、Missing 或
    Broken）；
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
- **这些路径只删除 `error` 和 `build_failed` 的沙箱。** 不再被任何行持有的沙箱
  由回收器删除（见"其他路径"）。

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
| Broken | `error`、`build_failed`、`destroyed`、`destroying`，或 desired 为 `destroyed` |
| Unknown | 查询失败、没有沙箱 id，或上表未列出的状态 |

启动中状态包括 `starting`、`restoring`、`creating`、`pulling_snapshot`、
`pending_build`、`building_snapshot` 和 `pending`。

## 启动时限

- 被看到处于 StartStuck 的沙箱有 30 分钟。
- 清扫或截止期第一次看到它的那次经过，把 `start_seen_at` 写入该行，
  使用 worker 的时钟。
- `start_seen_at` 在以下情况清除：
  - 一次经过看到 Running、StartPending、Draining、Down、Missing 或
    Broken 时。Unknown 保留它，因此无法访问的 provider 不能重启计时；
  - 每次所有者的启动（包括什么都没改变的）、每次成功的所有者停止、每次重置
    和每次转移。失败的停止保留它，所有者的停止也不例外；
  - 新部署时；
  - 结束时限的停止成功且行被记录之后。
- StartPending 没有时限：provider 正在处理启动，所有者可以停止它。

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
  Missing 或 Broken 的经过会清除它，清扫和截止期一样。
- **处理一个被遗弃的阶段**保留 `provision_timeout_reason`、`start_seen_at`
  和拒绝原因。它不是新的启动尝试。

| 视图 | 心跳清扫（Confirmed，心跳过期） | 供应截止期（Submitted，超过截止期） | 所有者的停止（任意阶段） |
|---|---|---|---|
| Running | 探测 `/healthz`。有应答则保留，并给出警告。无应答：先停止，再记录 Stopped "the agent stopped answering"。 | 先停止，再：对已有沙箱的启动，记录 Stopped `resume_not_started`；对新部署，记录 Failed "provision timeout"。 | 先停止，再记录 Stopped。 |
| StartPending | 保留，并给出警告 "the provider is restarting it"。 | 保持 Submitted；截止时间顺延 5 分钟。 | 先停止，再记录 Stopped。 |
| StartStuck | 30 分钟以内：保留。满 30 分钟：先停止，再记录 Stopped "the provider never finished starting it"。 | 30 分钟以内：保持 Submitted，截止时间顺延 5 分钟。满 30 分钟：按 Running 处理。 | 先停止，再记录 Stopped。 |
| Draining | 记录 Stopped "stopped by the provider"，不调用。 | 按 Down 处理。 | 记录 Stopped，不调用。 |
| Down | 记录 Stopped "stopped by the provider"，不调用。 | 对已有沙箱的启动，记录 Stopped `resume_not_started`；对新部署，记录 Failed "provision timeout"。 | 记录 Stopped，不调用。 |
| Missing | 记录 Failed "the sandbox is gone"。 | 记录 Failed "the sandbox is gone"。 | 记录 Failed "the sandbox is gone"，不调用。 |
| Broken | 记录 Failed；若为 `error` 或 `build_failed` 则删除。 | 记录 Failed；若为 `error` 或 `build_failed` 则删除。 | 记录 Failed，不调用。 |
| Unknown | 保留，并给出警告。 | 保持 Submitted；截止时间顺延 5 分钟，并给出警告。 | 调用停止。成功则记录 Stopped；失败则该作业以其原因失败。 |

- **所有者的停止从不无声结束。**
  - 不做调用的视图在任何阶段都写下它们的结果，Stopped 的行也不例外：
    Draining 和 Down 给出 Stopped，Missing 和 Broken 给出 Failed。
  - 停止调用失败时，重新读取 provider：
    - Draining 或 Down：记录 Stopped，作业成功；
    - Missing：记录 Failed "the sandbox is gone"；
    - Broken：记录 Failed；
    - 其他情况：作业以调用的原因失败，控制台显示 "Couldn't stop"。
  - 条件写入因该行已变化而落空时，作业发布该行的当前状态，绝不以 `Ok`
    无声结束。
- **截止期一直计到第一次上报。** 启动、重置或部署把它设在 5 分钟之后；被接
  受的 `/provision` 把它移到 30 分钟之后；第一次状态上报清除它。
- **对已有沙箱的启动**（恢复，或停止后的再启动）连同其截止期设置
  `provision_timeout_reason = resume_not_started`。新部署设置为空。截止
  期的每次写入都同时写入这两个值。
- **已停止行之后才上报的容器**只有通过所有者的启动才会被接受。Submitted
  的行像现在一样接受上报的容器。
- **无法上报的容器所在的行**（没有 `container_pubkey`，启动票据出现之前的
  启动）不由心跳清扫判断。截止期和所有者的停止对它的适用与任何行相同。
- **重新读取留下一个短窗口**，位于重新读取与停止调用之间。落在其中的
  心跳仍会使其沙箱被停止。随后的写入落空，下一次经过看到 Down 并记录
  Stopped "stopped by the provider"。
- **替换沙箱的重置或重试**先读取 provider。只有视图为 Running、
  StartPending、StartStuck 或 Unknown 时才停止旧沙箱。该停止失败时，重置
  以其原因失败并保留该行。对 Draining、Down、Missing 和 Broken，不做停
  止调用直接继续。

## 其他路径

- **容器的 `error` 上报。** agent 无法运行时（bootstrap、harness 选择、
  supervisor 重试耗尽）sealed 发送它；数据提交失败是 `warning`，绝不是
  `error`。该上报启动清扫的停止：先停止，再记录 Stopped "the agent
  reported an error: <细节>"，因此普通的启动可以带着它的数据再试。停止
  失败时，行保持其阶段，细节作为它的警告，下一次上报或清扫经过会重试。
- **公开的 `/probe`** 使用 `ProviderView::of`。它从不停止任何东西，只记录
  provider 报告为不在运行的状态：Draining 和 Down 给出 Stopped，Missing
  给出 Failed "the sandbox is gone"，Broken 给出 Failed。其余视图不改变
  任何东西。
- **被拒绝的 `/provision`**（对已授权启动的 401 或 403）把拒绝原因作为该
  行的警告记录下来，并保持 Submitted。截止期随后按表决定，其 Failed 或
  Stopped 的结果变为 Failed "<拒绝原因>"，因为普通启动会再次被拒绝。
- **存储或铸造失败的部署不持有沙箱。** 记录任一步骤 Failed 的那次写入在同
  一个事务里完成其余工作：把沙箱从该行解绑，结束它的启动，清除截止期，把
  容器设为未启动，并把沙箱放进待删除列表。
  - 它的容器从此既不能 `/provision` 也不能上报，即使失败发生在它的
    `/provision` 进行到一半时。
  - 不会为这样的行准备启动。`/start` 和 `/reset` 回答 409
    `identity_failed`。所有者重试部署，重试会创建新的沙箱。
  - 只有阶段写着 Failed 才算步骤失败。读不到回执的铸造保持 Submitted，它
    的沙箱也保留。
- **回收器**每分钟删除待删除列表里的每个沙箱，直到 provider 确认。它从不删
  除仍被某一行持有的沙箱。每次经过先把沙箱从所有存储或铸造为 Failed 的行
  上解绑，早先版本留下的行也因此被覆盖。

## 本文的位置

- 本文是认证器对这条规则的自我描述；共享契约 `docs/delegations.md`
  （及中文版）只指向它，因此清扫的变更不再改动契约文件。
