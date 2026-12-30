# sealed 架构

sealed 是 0G AgenticID 系统中的 **agent 运行时容器** —— 在 TEE
sandbox 里把链上一组加密的 iData 还原成可运行的 agent，跑起来后
持续把 agent 的状态演化写回链上。它跑在受 attestor 远程认证 (RA)
后下发密钥的 sandbox 里，进程内既是 framework 适配器的宿主，也是
对外 :8080 的反向代理，还顺便提供一个 unix socket 让 agent 本人
做需要钱包私钥的签名。

跟它对接的外部组件：

| 组件 | 关系 |
|---|---|
| attestor | sandbox 起来后向 attestor 发起 RA，换 `agent_seal_priv`。详见 [`attestor/`](../attestor/README.zh.md) |
| AgenticID 合约 | 读 `intelligentDatasOf` / `sealedKeysOf`。把 agent 的改动写上链的 `update`，启动时 attestor 说由它发就由它发，否则由 sealed 用 agentSeal 发（§5，提交） |
| 0G storage | 每条 iData 的加密 plaintext 真正的承载层。`/provision` 给了这个 agent 的存储账户钥匙时 sealed 用 0G Storage v2，否则用 v1（§5，0G Storage v1 与 v2）。v1 下载跑 `0g-storage-client` CLI，v1 上传通过同一 client 的 Go SDK 在进程内进行（`internal/dataplane/upload.go`）；v2 的读和上传通过 v2 SDK 的 relayer client 在进程内进行（`internal/dataplane/v2.go`）。密钥都不离开 sealed |
| agent framework | 0g-harness，sealed 唯一构建的 adapter（`main.go` 调 `harness.New()`）：sealed 从官方版本包以 `agent` 用户把 harness 作为子进程运行，监听 `127.0.0.1:8794`（§1、§6）。adapter 接口本身框架无关（见 `FRAMEWORK_ADAPTER.zh.md`） |

本文档讲**当前代码里实际跑的形态**和**为什么这么分**。

## 1. 启动流程

`main.go` 的 5 个 phase 严格按顺序走。某个 phase 失败**不会**把容器带下去：
`runMainPipeline` 记日志、上报 attestor、然后返回，`:8080` 继续服务
`/healthz` 和 `/log` 供诊断（`main.go:181-193`）。两个 listener —— 对外
`:8080` mux 和 `/run/seal-sign.sock` unix socket —— 在 Phase 1 **之前**就已经
起来了；在 `agent_seal_priv` 落进 `state.Agent` 之前，handler 一律回 503
（`main.go:166-168`）。

Phase 0 和 Phase 1 之间有一道闸：`provisionGate`（`main.go:196-217`）。
`ATTESTOR_URL` 或链相关 env 没设（本地开发）时它跳过整条流水线；
`privsep.Required` 失败时它**拒绝**流水线 —— sealed 不是 root，或者镜像里没有
一个拥有自己非 root uid/gid 的 `agent` 账户，或者 `/root` 无法被收紧为不带
POSIX ACL 的 `root:root 0711`（`privsep.SecureHome`），或者 agent 自己的家目录
`/home/agent` 无法创建（`privsep.PrepareAgentHome`），或者 `/root` 里仍有可能被
其他 uid 改过的条目（早先让 agent 拥有 `/root` 的 sealed 留下的）而无法移走或
改为 root 所有（`privsep.ReclaimHome`），或者无法给 sealed 设置 `no_new_privs`（它启动的每个
进程都会继承；`privsep.HardenSelf`；这四步都在启动时由 `privsep.Harden` 执行，
全部成功之前 `Required` 一律拒绝）—— 所以
`agent_seal_priv` 永远不会被取进一个框架会以 sealed 的 uid 运行、或能替换 root
从其家目录运行之物的容器。这种拒绝比某个 phase 失败更安静：
只记日志（`/log` 里一行 `FAIL`，写明原因和修法）。attestor 那边收不到任何上报，
因为 `/status` 要用的正是这次启动拒绝去取的那把密钥签名；改由 attestor 的
provision 超时扫描兜底：sandbox 创建或重建后 `PROVISION_TIMEOUT`（5 分钟）内
`/provision` 没来，扫描就会接手
（`attestor/crates/worker/src/jobs.rs:22`、
`attestor/crates/worker/src/main.rs:228-254`）。扫描把 `container_stage` 置为
`Failed`（原因 `provision timeout`），于是这条部署显示为 `offline`，而不是
`failed`：`failed` 指部署本身没走完（存储或 mint 失败），而存储和 mint 都已落地
的部署出了容器故障，显示的是 `offline`
（`attestor/crates/shared/src/types.rs`（`derive_phase`））。在同一个镜像上重新
上线只会再被拒一次。补救是换一个修好的镜像（修法就是那行 `FAIL` 写的），再在它上面
全新创建一次 —— 上线（`/start` 带 `create` 信封）或 `/reset`。

```
Phase 0  attest           解析环境、校验 v3 容器证书（SANDBOX_SEAL_ATTESTATION）：
                          SANDBOX_SEAL_KEY ↔ 证书 pubkey，恢复 provider 签名者 ——
                          正是它签名的 attestor TLS 声明 pin 住每个 attestor 请求
                          （internal/attestorhttp）
                          ↓
gate     privsep          privsep.Required：框架将以 `agent` 用户运行、/root 仅
                          root 可写（SecureHome）且没有其他 uid 能改的条目
                          （ReclaimHome）、/home/agent 已就位
                          （PrepareAgentHome）、no_new_privs 已设置
                          （HardenSelf），否则记一行 FAIL（原因 + 修法）
                          就停 —— 没有密钥、不发 /status；
                          由 attestor 的 provision 超时扫描把它标为 `offline`
                          ↓
Phase 1  provision        GET /provision（generation、certificate_required）→
                          POST /provision：用容器密钥签名的 boot claim，仅在需要时
                          附带证书；以退避（1 秒起翻倍到 30 秒）重试，直到 sealed
                          启动后 10 分钟 → 用同一把容器密钥 ECIES 解出响应里的载荷：
                            · agent_seal_priv            （缺了是致命的）
                            · 本次启动的 status 凭据      （缺了是致命的）
                            · owner 的 settings document （不透明 blob；未配置过的
                              agent 就没有，解密失败只记日志丢弃、不致命）
                            · 存储账户的钥匙              （没有就用 0G Storage v1；
                              解不开是致命的）
                          另有明文的 `commits`（`"attestor"`：update 由它发）、`commit_block`
                          （上一笔提交所在的区块：不向落后于它的节点读链）和 `owner_since`（现任 owner 取得该 agent 的 unix 时间；
                          从未转移过则为 0；§7）
                          然后 scrub SEAL_BOOT_TICKET / SANDBOX_SEAL_KEY / SANDBOX_SEAL_ATTESTATION / API_KEY
                          ↓
Phase 2  chain bootstrap  按 sealId 查 agentId、iData 和它的 sealedKeys、owner、
                            sealed 和 harness 两份名单：都取自同一个区块
                            （`internal/chain/view.go`）；Phase 1 还没结束就已开始，见下
                          逐条打开 datakey；内容等 Phase 3 用到时才下载（0G Storage，§5）
                            并解密（`restore.go`；克隆的 `upstream` 记录从不下载：
                             upstream 合并时才读它，不交给任何 restore —— §5）
                          ↓
Phase 3  framework        Restore (A→B→C 三轮；A 轮不动这个容器磁盘上已经有的 role，
                            见下；C 先转换退役框架的 role，再对不在
                            Roles() 里的链上 role 调 HandleLegacy) →
                          定下 owner 的 document：provision 下发的 blob；只有当它
                            没有 model 时，才用 adapter 刚从退役链上 role 里
                            恢复出来的那份，并用 report.SeedSettings 回存 →
                          seedCurrentSnapshots (phase 1, pre-Start) →
                          mgr.Start → PreStart → adapter.RenderSettings → adapter.Start
                            (从版本包 spawn harness，带上 agent doc 和
                             渲染出的环境变量) →
                          等 harness 说它能接消息（`GET /readyz`）→
                          watcher.New + Run
                          ↓
Phase 4  status report    通知 attestor /status 整条流水线成功（level="running"）
                          ↓
长跑期                     proxy on :8080 + sign socket + watcher 30s tick +
                          manager 监工 agent 进程 + 5min heartbeat 把
                          currentStatus（severity 单点真源）回报给 attestor
```

只在 Phase 4 之后才有"agent 在线"。Phase 3 的 seed 是 watcher 比对的起点（详见 §4）。

**提前开始的事**（`headstart.go`）。Phase 1 等 attestor 的时候，sealed 已经在读链、取模型
目录，并下载、解开这个容器上次跑的 harness 包；新容器则是名单里最新的那个。这些都不会未经
核对就使用：
- 链上读到的内容，要同时满足：不早于最后一次提交所在的区块；owner 与 attestor 这次核对过的
  相同（回答里的 `owner`）；发问到现在不超过 10 秒。attestor 没有说出 owner 时，只认在它回答
  之后才发问的。否则重读，最多两分钟，之后这次启动以版本之外的原因结束。还没铸造的 agent 每半秒
  看一次。此后，落后于这次读取的节点说的 owner 也不算数。
- 包只有在读到 harness 名单、并且名单里有它之后才运行。

读链分两次问完，用 Multicall3（`0xcA11bde05977b3631167028862bE2a173976CA11`，
`tryBlockAndAggregate`）；不支持它的节点或链，改为逐个询问。

**数据一起读**（`readahead.go`）：这个磁盘上还没有的文件按需要的先后提前取，0G Storage v2
同时 16 个，v1 同时 8 个，最多 32 MB 在等。写入和哈希核对照旧逐个进行。新容器在
`encrypted_storage` 里会被告知 agent 最新版本由哪些文件组成（`files`），一拿到钥匙就开始取，
最多同时 32 个，这时链还在读（`internal/dataplane/early.go`）。回答里带 `files_ahead: true` 时，
attestor 在容器起来之前就已经开始读这些文件，用一个流交过来（`POST /agent/files`，`filesahead.go`），
由 agentSeal 签名去取；每个文件都要对得上自己的哈希，没来的、对不上的去存储读。
两边都取不到的，照其余文件的办法读。
这份清单不决定任何事：有哪些文件，以链上为准。新 agent 和它的克隆，
第一份数据在存储还没有它的时候由 attestor 提供（回答里的 `first_data`，`firstdata.go`）；
它的根哈希必须与链上写的一致。attestor 给不出来就去存储读，两边轮流问，直到有一边给出来。

**harness 自己说什么时候能接消息。** 在那之前不上报"运行中"。一分钟后它还没说，就带着警告
上报"运行中"，并继续询问。没有 `/readyz` 的 harness 包，改问它的会话列表
（`GET /v1/sessions`），它能接消息了才会回答；5 秒内没有答上来，照样上报"运行中"，并再读
一遍它的各个 role。试运行的 sealed 在上报 5 秒之后才告诉加载器自己起来了。

**绑定在退役框架上的 agent**（LEGACY(framework-migration)）。Phase C 先读 agent 的
`framework` role 里的名字（`legacy_migration.go`）。没有这个 role、是 `0g-harness`
或它的旧名 `dsh`：不用转换。是 `openclaw`、`hermes` 或 `prime-agent`：这次启动就把
agent 的 role 转成 0g-harness 的（`internal/framework/harness/legacy`；映射见
[`docs/framework-migration.zh.md`](../docs/framework-migration.zh.md)），转换后的第一次
提交不带 `framework` role（这次提交上链之前同一个容器重启，会保留磁盘，不再重新转换：
`converted.json`、`convertOnce`）。其他名字，或者条目解析不了：启动停下，因为 0g-harness 读不了
那个 agent 的数据。0g-harness 不声明 `framework` role：`HandleLegacy` 记一条日志后忽略它，
agent 下一次提交时就不带它（uploader 按 `Roles()` 重建条目表，§5）；从不提交的 agent
会一直留着它，每次启动都被忽略。

Phase 1 按类别处理 attestor 的回答（`internal/provision`）：400 和 401 直接结束；
403 重读一次授权，只有拿到更新的 generation 才重新 claim，否则结束；409（sandbox id
尚未落库，或 `certificate_required`）重读授权后重试；429、5xx、传输错误和 attestor
TLS 声明失败都重试。每次 `POST` 沿用本次启动唯一的 `boot_id`，并用更晚的
`boot_started_at` 重新签名。没有任何秘密进入 `/log`：不含 ticket、密钥、签名或原始
env 值，attestor 的错误正文最多显示前 256 字节且只占一行。

Phase 4 的 `running` / `warning` 报告还携带本次启动凭据和实际使用的配置摘要。
attestor 只在凭据仍为当前启动、摘要匹配、下发版本仍为当前版本时，才把它提升为
last-known-good。旧容器的状态不能覆盖新容器，回退配置也不能确认新版本。
反复启动却未确认的版本仍由 `/provision` 的计数策略回退到上一份可用文档。
凭据仅由已授权的新启动领取，重复、旧代次和旧容器票据均被拒绝；凭据是随机 token，
ECIES 加密给容器，状态、心跳和版本确认在同一数据库事务中完成（`routes/status.rs`、
`repo.rs::apply_status_report`）。不带凭据的报告会被拒绝，sealed 也从不发送。本版
sealed 要求配套的 provider 和 attestor（v3 证书、attestor TLS 声明、上面的
`/provision` 形状）；所有 agent 都要重建到它上面。

### 加载器、停机和分层运行

sealed 镜像（`images/harness/Dockerfile`）里的 PID 1 不是 sealed，而是加载器（`cmd/loader`）；
镜像不带 sealed 程序。每次启动，加载器向 `CHAIN_RPC_URL` 发 `eth_call` 读信任合约的
sealed 名单（先读 AgenticID 的 `trustRegistry()`，再读信任合约的 `listed(SEALED)` 和
`isListed(SEALED, 哈希)`，`allowlist.go`），选上次跑的版本（还在名单里、在这里没失败过），
否则选它换下来的版本，再否则按名单从新到旧选（`supervise.go` 的 `choose`）。没有的版本按哈希
从制品发布处下载（`fetch.go`；不超过 64 MiB，哈希对上名字才留下；对不上的，这个容器里不再
下载）。执行前一刻核对程序哈希；链上明确答"在"的版本才执行；名单读不到，或者名单里没有能在
这里跑的版本时，什么都不执行，过 30 秒起、加倍到 5 分钟后再读名单。它把 sealed 作为子进程启动，
环境变量原样传下去，另加 `SEALED_HASH`（它核对过的哈希）和 `SEALED_TRIAL`（试运行）；转发
SIGTERM、SIGINT、SIGQUIT 和 SIGHUP；收到停止信号后 sealed 2 分钟内没退出就杀掉；回收所有孤儿
进程。这个容器里还没起来过的版本都以试运行方式启动，新容器的第一个版本也是：没确认起来就退出、
或者 20 分钟内没确认的，记下它在这里失败，启动下一个版本。它还按 sealed 的请求（SIGUSR1）换
sealed 版本，前提是链上列着新版本，换之前清掉旧 sealed 留下的进程（`LAYERS.zh.md` 第 3 节、
3.1）。sealed 自己退出时重启它，10 分钟内最多 5 次；退出码 76（owner 重启 sealed）立即重启、
不计次数，退出码 69（因为版本以外的原因起不来）过 30 秒起、加倍到 5 分钟后再启动同一个版本，
不算在这个版本头上。它的状态目录是 `/var/lib/loader`（只有 root 能进）。它和 sealed 一样是
root、不可 dump、设置 `no_new_privs`，只链接标准库和 `golang.org/x/sys`
（`TestLinkedPackages`）。

加载器启动的 sealed（设了 `SEALED_HASH`）只在 attestor 声明分层流程时才在 `/provision`
申请；否则什么都不申请，以 69 退出（`internal/provision` 的 `LayeredRequired`）。

不是 PID 1 的 sealed 会处理 SIGTERM 和 SIGINT（`shutdown.go`）：停下监视器，停掉框架
（之后不再重启它），等监视器手上那一轮跑完（正在经 attestor 做的提交会立刻中止）。提交由
attestor 发、并且 agent 已在 0G Storage v2 上或者上一次提交被要求等一等的，再交最后一次提交
（§5，提交）。然后以 0 退出，总共不超过 90 秒。其他情况不另起提交：平台发出停止信号约 10 秒后
就杀掉容器，一次 0G 存储 v1 的上传就可能用掉大半。最后一次提交之后的改动留在磁盘上：sealed 在 `/var/lib/sealed/synced.json`（只有 root
能读写）记着这个容器从链上读过、或者交出去过的版本，每个 role 留最近 64 个。下次启动时，链上是
其中之一，这个 role 就保持磁盘上的样子，不向存储要任何东西，agent 改过的由监视器提交
（`restore.go`、`synced.go`；只对 adapter 经 `framework.UncommittedKeeper` 指明的 role）。只有
别处来的版本才会覆盖磁盘。重建容器只留下链上的 iData。作为 PID 1 运行时 sealed 不处理这些信号。

harness 只从官方版本包运行：sealed 按哈希从制品发布处下载，解开到
`/opt/0g-harness/<sha256>/`，root 所有，agent 只能读和执行（`internal/layers`）；镜像不带包。只要
sealed 知道 provider 的 endpoint，它的模型调用就经 sealed 的推理代理（`internal/inferproxy`），
native 的 `openai` 和 `anthropic` 也一样，用 sealed 固定的官方地址
（`inference.NativeEndpoint`）：sealed 定地址和模型名，把平台
说明放进每个请求的系统提示末尾，key 由凭证代理代填，harness 拿到的是占位值。owner 经
`/_seal/auth` 拿到的令牌不是 harness 校验的那个，proxy 在入口核对后换掉；harness 的路由
逐条列出（`framework.Route.Endpoints`）；它可以经签名 socket 请求重启
（`POST /harness/restart`），owner 可以经 `POST /_seal/restart` 重启 harness 或 sealed
（`ownerrestart.go`）。签名 socket 拒签发往 AgenticID `update` 或 `updateAt` 的交易，
并把每个签名和拒绝记下来给 owner（`/_seal/signatures`）；各 socket 把端点作为 MCP 工具提供
（`POST /mcp`，`internal/sealmcp`），由 harness 注册成原生工具。这两项都由 adapter 声明
（`framework.SigningRules`、`framework.RuntimeTools`）。sealed 上传的每个 iData 条目都带加盐的明文承诺
（`internal/uploader/commitments.go`）。attestor 声明分层流程后，sealed 上报自己的哈希、
签 ServeProof v2，并在开机、每次设置推送和每次心跳时按规则换 harness 和 sealed：owner 在
设置文档 `versions` 里选的版本（信任合约列着时），否则保持正在跑的版本，它被下架时换到最新
登记的版本（`layered.go`）。开机时 harness 依次退到这个容器上次跑的包、名单里从新到旧的包；
一个能跑的都没有时，sealed 以 69 退出，由加载器过一阵再启动它。
完整设计见 `LAYERS.zh.md`。

### settings document 为什么走 `/provision`

它本可以搭 sandbox env，这里是刻意不走。owner 签名的 sandbox envelope 里的 env
只在容器 **create** 时下发，`start` 不带 —— 所以**恢复（resume）**起来的容器会
完全没有配置。`/provision` 每次开机都跑，resume 也跑，而且它本来就在传一份加密到
容器 pubkey 的秘密，于是 document 搭现成的通道、而不是新开一条
（`internal/provision/provision.go:74-83`、
`attestor/crates/api/src/routes/provision.rs:12-16`）。

attestor 只把它当不透明字节存和发 —— 不解析、不校验、不打日志，这正是"扩词表不用
动 attestor schema"的前提。完整通道（谁能写、什么是持久的、每个 adapter 拿它干
什么）在 [CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md)；本节只讲它在启动流程里落在
哪一步。

### `PreStart`：每次 spawn 之前都渲染，而不是开机渲染一次

`manager.StartParams.PreStart` 在**每一次** `adapter.Start` 之前跑 —— 首次、
`Reload`、崩溃重启一视同仁（`internal/manager/manager.go` 的 `preStart`）。
`main.go` 把它接到
`adapter.RenderSettings(ctx, settings.ResolveForRegistry(ctx, live.get(), credential, registry))`
（`main.go` 的 `startAgent`）。

之所以做成 hook 而不是 `RuntimeContext` 上的一个字段：`RuntimeContext` 在首次
`Start` 时被捕获一次、之后每次重启原样回放，所以搭在它上面的东西在容器整个生命期
里都是冻住的 —— 运行期改了配置，下一次重启就会被回滚。thinking level 住在 settings
document 里，`settings.Resolve` 在每次渲染时重算这个 bound。

## 2. 包结构

```
sealed/
├── main.go                       入口；编排上面 5 个 phase + heartbeat + handleDrift
├── status.go                     runtimeStatus 单点真源（running/warning/error）+
│                                 severityOf 错误分类器；handleDrift + heartbeat 都读它
├── defaultmux.go                 init 时替换 http.DefaultServeMux，丢掉被链接进来的库
│                                 在上面注册的 /debug 路由
├── legacy_migration.go           LEGACY(framework-migration)：转换绑定在退役框架上的 agent（§1）
├── saves.go                      按 /provision 给的用 0G Storage v2 或 v1；每 30 分钟核对一次，
│                                 有提交没了结时每分钟一次；
│                                 链上是不是这个容器的内容；停止时交最后一次提交（§5）
├── cmd/loader/                   加载器，镜像的 PID 1（§1）
├── internal/
│   ├── config/                   env 解析、运行参数
│   ├── chain/                    AgenticID 合约 view + tx 包装
│   ├── dataplane/                ECIES 解 sealedKey + AES-GCM 解/加密 iData +
│   │                             0G Storage Download（v2 relayer、v1 CLI）/
│   │                             Upload（v1 进程内 Go SDK）/ UploadV2（v2 relayer）
│   ├── commit/                   POST /agent/commit：把提交交给 attestor（§5）
│   ├── attestorhttp/             attestor HTTP 客户端，TLS 由 provider 签名的声明 pin 住
│   ├── eip712/                   v3 证书与 attestor TLS 声明共用的 EIP-712 domain、摘要和
│   │                             签名者恢复
│   ├── provision/                v3 容器证书；/provision 的 boot claim、重试和响应解封装
│   ├── report/                   /status 上报到 attestor
│   ├── logger/                   结构化日志（公共写入 logger.Logf，被 proxy 暴露成 /log.html）
│   ├── framework/                framework 适配器抽象 + 可选能力接口
│   │   ├── harness/              0g-harness 适配器（§6；node；运行 sealed 安装的 harness 版本包）
│   │   └── conformance/          可执行不变量套件,adapter 在测试里跑
│   ├── settings/                 owner 的配置 document：Doc（owner 选的那部分，唯一被持久化的）
│   │                             + Resolved（Doc 加上平台每次开机算出来的部分，哪儿都不存）
│   ├── inference/                框架无关的 provider 知识，拆成两半：ModelFacts（不管谁托管
│   │                             都成立的模型事实）和 Endpoint（只有平台路由的 provider 才
│   │                             由平台提供的接线）
│   ├── manifest/                 directory-manifest 格式 + 确定性 tar.gz
│   ├── platform/                 sealed 注入的教义/上下文文本：context.go 生成平台段内容
│   │                             （身份 / 主权 / 能力……），由各 adapter 投递进自己的上下文
│   │                             文件；markers.go 是共享的 marker 段 upsert/strip I/O
│   ├── state/                    Agent 共享状态（chainSnapshot + currentSnapshot + phase）
│   ├── manager/                  agent 进程生命周期 + 监工
│   ├── uploader/                 drift → 0g-storage upload + 提交（chain.Update，或交给 attestor）
│   ├── watcher/                  30s tick 跑 EvolutionFor、触发 uploader.Apply
│   ├── sealmcp/                  把 agent socket 的端点作为 MCP 工具提供（socket 上的 POST /mcp）
│   └── proxy/                    :8080 反向代理 + 签名 + 日志页
└── images/harness/               sealed sandbox 镜像：base + 加载器；也构建发布在 artifacts release
                                  上的 sealed 程序和 harness 版本包
```

### 各包职责一句话

- **chain**：所有 AgenticID 链 view / tx 在这里收口，外面拿不到 `*ethclient.Client`，只能拿语义 API（`Open` / `Look` / `IntelligentDatasOf` / `Update` 等）。唯一在别处发出的交易是 0G Storage v1 的 flow 提交，由 `dataplane.Upload` 通过存储 SDK 发出；v2 上传不发交易
- **dataplane**：iData 加解密 + 0g-storage 传输；不调用 AgenticID。`UnsealDataKey(sealed, priv) → dataKey`、`Decrypt(ct, key)`、`Encrypt(pt, key)`；`ParseStorage` 读出存储账户的钥匙；`Download(root, location)` 按 §5（0G Storage v1 与 v2）读；`UploadV2` 经 v2 relayer 上传，用存储账户的钥匙签名，每个 blob 上限 90s；v1 的 `Download` 经 `privsep.RootCommand` 跑 `0g-storage-client download`（只在仅 root 可写的 `PATH` 目录中解析；由 `images/harness/Dockerfile` 按 `go.mod` 里钉住的 SDK 版本安装到 `/usr/local/bin`），输出写进仅 root 可访问的临时目录；`Upload` 通过同一 client 的 Go SDK 在进程内上传，并自己提交 0G 存储的 flow 交易（SDK 连 `CHAIN_RPC_URL`），用 sealed 持有的 agent_seal 密钥签名 —— 不起子进程、不写临时文件 —— 每个 blob 上限 90s。上传与 sealed 共用进程，因此没有隔离：SDK 自己起的 goroutine 里一旦 panic，或上传期间内存耗尽，结束的是 sealed（见 `QUIRKS.md`）
- **framework**：定义 `Framework` 接口（adapter 协议）+ `RuntimeContext` + `RoleSpec{Name, Shape}` + 共享类型如 `StartParams`、`StartResult`。**不依赖具体框架**
- **settings**：`Doc`（provider / model / thinking / 不透明的 `others` 段 / 版本选择）是 owner 的 document，也是唯一被持久化的那一半；`Resolved` 再加上平台在 Start 时算出来的部分 —— endpoint、输出预算、模型吃不吃 reasoning bound —— 哪儿都不存，因为存下来的副本会过期、然后跟算出来的值打架（`settings.go:10-15`）
- **framework/harness**：0g-harness adapter，`main.go` 构建的那一个（§6）
- **manifest**：directory-manifest 的 `Manifest{SchemaVersion, Kind, Entries []Entry{Path, Kind, ContentHash, Size, StoragePtr}}` + 确定性序列化（按 Path 排序）+ `StripStoragePtrs` 把 entries 的 StoragePtr 置零以便算 watcher-facing hash + 确定性 tar.gz（用于 skill/canvas 子树）
- **state**：`Agent` 持有 `chainSnapshot` + `currentSnapshot` 两个 `Snapshot{PerDim: map[string]DimEntry{ContentHash, DataHash}}`，所有 drift 比对都走这里
- **manager**：`Start(ctx, params)` 调 adapter.Start spawn agent + 起 supervisor goroutine，agent 死了清状态 + 触发 onFailed
- **uploader**：`Apply(plaintexts)` 拿 watcher 收集的"每个 role 当前 plaintext"，跟 chainSnapshot 比对，调 `pushLeaf` 或 `pushManifest` 上传 0g-storage，再提交：交给 attestor，或自己发 `chain.Update`
- **watcher**：30s ticker，跑 `EvolutionFor` 收每个 role 的现在 plaintext，调 `UpdateCurrentSnapshot` 算 drift，有 drift 就触发 OnDrift（接到 uploader.Apply）
- **proxy**：:8080 上的标准库 `net/http`（`http.NewServeMux` + `ListenAndServe`），承担三个职责：(1) `/hello` 返回 agent 身份信息 + serve-proof，(2) 把 adapter 声明的路由反代给 harness（`127.0.0.1:8794`），把 agent 注册的 `/api/*` 服务反代给各自的 loopback backend，(3) `/log.html` / `/log/agent.html` 实时日志页

## 3. 核心抽象：Framework adapter

外面（main / watcher / uploader / proxy）只认 `framework.Framework`
接口，不知道 0g-harness 内部长什么样。这个接口就是 adapter 接入的口子。

> **想接入别的 agent 框架？** 完整的 adapter 契约——逐方法语义、
> 不变量、调用点地图、manifest 格式——在 [FRAMEWORK_ADAPTER.zh.md](FRAMEWORK_ADAPTER.zh.md)。
> 本节只是架构概览。

```go
type Framework interface {
    Name() string
    Version(ctx) (string, error)                     // best-effort 探测（core 暂未消费）
    Roles() []RoleSpec                               // 声明本 adapter 拥有的所有 dim
    Defaults(role string) []byte                     // 返回该 role 的 canonical 空状态
    Restore(ctx, role, plaintext []byte) error       // 把 plaintext 落到内存/磁盘
    LoadEntry(ctx, role, path) ([]byte, error)       // 读一个 manifest 子条目的 canonical plaintext
    RestoreEntry(ctx, role, path, plaintext) error   // 反向：写一个 manifest 子条目
    EvolutionFor(ctx, role) ([]byte, error)          // 读现在磁盘/内存 → canonical plaintext
    HandleLegacy(ctx, role, plaintext) error         // 不在 Roles() 里的链上 role（如 persona）
    RenderSettings(ctx, settings.Resolved) error     // 把 owner 的 document 放到本框架读配置的地方
    Start(ctx, RuntimeContext) (StartResult, error)  // spawn agent 子进程
    AuthResponse(ctx) (any, error)                   // /_seal/auth 的 owner 专属载荷
    FrameworkFacts() platform.FrameworkFacts         // 共享 agent-doc 模板的填空值
    Stop(ctx, gracefulTimeout) error                 // SIGTERM → SIGKILL
    Liveness(ctx) error                              // 监工探针
    Readiness(ctx) error
}
```

必选接口之外：

- **`MonitorExit(onExit func(err error))`** ——`manager.Adapter` 额外
  要求的（进程死亡 callback，让监工不用轮询）。`main.go` 把 adapter 作为
  `manager.Adapter` 交给 manager。
- **可选能力接口**（`SubprocessLogProvider`、`RouteProvider`、
  `SessionClearer`、`SessionCompactor`、`LegacySettingsSeeder`、
  `UncommittedKeeper`、`LayeredRuntime` 等）——core type-assert，adapter 缺哪个就
  优雅降级哪个。表格见 FRAMEWORK_ADAPTER.zh.md §2.2。

sealed 只构建一个 adapter，即 0g-harness（`main.go` 调 `harness.New()`），在 Phase 2
跑完后把它绑进 proxy（`SetAdapter`）。链上绑定在退役框架上的 agent 在启动时转换（§1）。
`manager.Reload` 永远走 Stop + Start。

**两个 Shape**（见 `framework.go` 的 `Shape`）：

- **Leaf**：iData 加密 plaintext = role 的 canonical 字节本身。persona `APPEND_SYSTEM.md` 走这条。没有 role 承载框架配置文件 —— 见 §6。
- **DirectoryManifest**：iData 加密 plaintext 是一个 manifest，列出子条目；每个子条目自己是一份独立的加密 blob，按 manifest entry 的 `StoragePtr` 找。`skills/`、`memory/`、`memory-public/` 走这条。

**两态 plaintext**（DirectoryManifest 专属，§7 详细讲）：

- **empty-ptr 形态**：`EvolutionFor` 输出，每个 entry 的 StoragePtr 字段是 zero。这份 plaintext 的 sha256 = "watcher-facing contentHash"，是 `chainSnapshot[dim].ContentHash` 应该存的值。
- **filled-ptr 形态**：`pushManifest` 上传前把每个 entry 的 StoragePtr 填上对应 0g-storage 哈希（v1 root 或 v2 data hash）+ size，再 marshal，加密上传。链上 `dataDescription.storage_ptr.root_hash` 指向 filled-ptr 那个 blob。

下次 bootstrap 从链拿到的是 filled-ptr 形态，**必须**先 `manifest.StripStoragePtrs` 转成 empty-ptr 再 sha256 才能跟 watcher 算的对得上，否则每次重启都 phantom drift（这是 §7 的一个修复点）。

**`RenderSettings` 是唯一一个跟 iData 无关的方法。** 接口上其他方法搬的都是链上锚
定的状态；`RenderSettings` 拿的是 `settings.Resolved` —— owner 的 document 加上
平台为这次开机算出来的部分 —— 把它放到框架读配置的地方：对 0g-harness 来说是
harness 进程的环境变量（它没有配置文件，§6）。这是整条配置通道里唯一没法共用的一段，
因为只有 adapter 知道自己的方言。平台依赖它的两条规则（`framework.go` 的
`RenderSettings`）：

- **幂等。** 同一份 `Resolved` 进去，磁盘上出来同样的字节。watcher 对磁盘字节算
  hash，渲染只要不确定，每个 tick 都会报 drift。
- **平台的值赢。** 先落 owner 那段不透明的 `others` overlay，**再**把平台自己那
  些键写在它上面 —— endpoint、effort bound、输出预算、凭据。靠的是顺序而不是排除
  名单，这样 overlay 既加得进框架认识的键，又关不掉 bounded reasoning、钉不死一个
  catalog 后来会改的线格式。

`main.go` 从 `manager.StartParams.PreStart` 调它，每次 spawn 之前都调 —— 为什么是
hook 而不是 `RuntimeContext` 的字段，见 §1。

**`Restore` 必须满足交换律 + 幂等性**：每个 role 只拥有磁盘 / 内存中自己那一片切片，所以 adapter 的 `Restore(role, plaintext)` 在多次调用之间顺序无关——任意排列同一组输入产出同样的最终 composed 状态；同一 role 连续 Restore 不同输入只有最后一次生效。bootstrap 的 A→B→C 三轮 Restore（先 leaf、再 manifest 父、再 manifest 子条目）依赖这条性质：每轮独立处理一类 role，相互不破坏。`Start` 是唯一的"落盘 + spawn 子进程"入口，把 adapter 内部累积的 composed 状态一次性交给子进程。

## 4. 核心状态：两个 snapshot

`internal/state/state.go` 的 `Agent` 持有两个独立 `Snapshot{PerDim: map[string]DimEntry}`：

| 字段 | 谁写 | 含义 |
|---|---|---|
| `chainSnapshot[dim]` | bootstrap `SeedChainSnapshot` 初始化一次；之后只有 `RecordChainUpload` 在 chain.Update tx 确认后再更新 | 链上**当前**这条 iData 的 ContentHash + DataHash；placeholder（链上没条目）时 ContentHash 取 `sha256(adapter.Defaults(dim))`、DataHash 为空 |
| `currentSnapshot[dim]` | phase 1 seed、phase 2 seed、watcher tick 都会调 `UpdateCurrentSnapshot` | **采样簿** —— 上一次跑 `EvolutionFor(dim)` 算出来的 ContentHash 落账 |

drift 公式：

```
drifted = (chainSnapshot[dim].ContentHash != currentSnapshot[dim].ContentHash)
```

`UpdateCurrentSnapshot` 同时打日志：

```
iData local[init]:   dim=X hash=A chain=B (pinned|placeholder) -> DRIFT|MATCH   ← prev 为空（首次采样）
iData local[change]: dim=X hash=A (prev=P) chain=B (pinned|placeholder) -> DRIFT|MATCH   ← 真发生变化
```

`SeedChainSnapshot` 打：

```
iData chain: dim=X hash=H pinned (data=0x..)              ← 链上真有
iData chain: dim=X hash=H placeholder (no on-chain entry) ← 链上没有，H 是 defaults 占位
```

**为什么是采样而非 live**：watcher 比对的是「上次跑 EvolutionFor 出
来的 hash」vs「链上 hash」。如果 currentSnapshot 是 live（每次访
问都重新跑），它跟自身永远相等，drift 检测就空转了。

## 5. iData 演化机制

```
              ┌─ watcher tick (30s) ───────────────────────────────────┐
              │  for each role:                                        │
              │    pt := adapter.EvolutionFor(role)                    │
              │    h := sha256(pt)                                     │
              │    drifted := agent.UpdateCurrentSnapshot(role, h)     │
              │  if any drifted: OnDrift(plaintexts, drifted)          │
              └───────────────────────────┬────────────────────────────┘
                                          │
                                          ▼
                                   uploader.Apply(plaintexts)
                                          │
       chainEntries := chain.IntelligentDatasOf(agentID)               ← 拉链上当前快照
       chainSealedKeys := chain.SealedKeysOf(agentID)                  ← 同步拿 sealedKeys
                                          │
       ┌─ 对每个 role 决定 outcome ───────────────────────────────────┐
       │  isDefault → 略掉（§16.10：plaintext = defaults ↔ 无链条目） │
       │  已同步 → 复用链上 entry 原样塞回                            │
       │  diverged → resolveKey → pushLeaf 或 pushManifest             │
       └───────────────────────────────────────────────────────────────┘
                                          │
       newEntries + newSealedKeys 准备好后                              ← wholesale 替换语义
       提交：交给 attestor，或 chain.Update(agentID, newEntries, …)     ← 一笔 tx 替换整个 iData[]
                                          │
                                          ▼
       per role 调 agent.RecordChainUpload(role, contentHash, dataHash)
       同步 chainSnapshot 到刚上链的值
```

几个值得注意的语义点：

- **wholesale replace**：合约的 `update(tokenID, newDatas, sealedKeys)` 替换整个 iData 数组，不是 patch。要"删"一条 role 就让 newDatas 里不包含它（uploader.Apply 把 isDefault 的 role 自然剔除，所以"恢复默认 → 链上消失"）。合约不收空数组，所以所有 role 都是默认值时，第一个目录型 role（0g-harness 是 `skills/`）带着默认内容留在链上。
- **三种 outcome**：unchanged 复用、isDefault 不带、diverged 真的上传。
- **single tx coalescing**：30s 内连续 N 个 drift 在同一 tick 里被打包成一笔 tx，gas 只花一次。
- **已同步**：一个 role 只有在明文就是上次提交的那份、而且链上的条目正是这个容器自己写的或读过的那一条时，才算已同步。别人写上去的条目（这个 agent 的另一个容器写的）会在下一次提交时换成这个容器的；这个容器自己以前交过的条目，说明那次提交晚到了，就从它接着往下做。还没看到上一笔提交的节点不会被用来读链（`chain.NotBefore`）。`saves.go` 每 30 分钟核对一次。
- **duplicate-role hard-fail**：链上若出现两条相同 `dataDescription` 的 iData，bootstrap 立刻拒绝启动并上报 error。同一 role 配两个不同 `storage_root` 时 agent 身份不确定，fail loud 比静默挑一条更安全。
- **`upstream` 记录**：克隆的 `upstream` role（见下文 *Upstream 合并*）归 sealed 自己所有：没有 adapter 声明它，bootstrap 既不下载也不 restore 它，`uploader.Apply` 在每次 update 里把链上条目和它的 sealed key 原样带上；它是唯一不会被丢掉的未声明 role。只有 upstream 合并会写一条新的（`uploader.ApplyWith`）。

### 什么是 iData，什么是部署参数

运行中的容器里有两类状态，很容易混为一谈，因为它们都是"owner 在意的东西"：

| | iData —— 一个 declared role | 部署参数 |
|---|---|---|
| 例子 | persona（`APPEND_SYSTEM.md`）、`skills/`、`memory/`、`memory-public/` | provider + model pin、thinking level、那段不透明的 `others`、推理凭据 |
| 存在哪 | 0g storage 上的加密 blob，`dataHash` 锚在链上 | attestor 的 deployment 行（`settings` JSONB）；凭据走 env |
| 谁写的 | agent，靠跑出来的 | owner |
| 转让时是否随行 | **是** —— 它本身就是资产 | 否 |

判断一样东西归哪一桶的检验标准：**丢了还能不能重新给一份？** 记忆没法重建；
model 选择十秒钟就能重挑一次。是这个不对称性、而不是"它算不算配置"，划出了那条
线 —— 这也是没有任何 role 承载配置的原因（[CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md)）。

三个后果：

- **修复在下一次开机就到达每个 agent。** 框架的配置在每次 Start 时从 owner 的
  document 渲染，所以 agent 铸出来之后才发的修复 —— bounded reasoning、按 catalog
  来的输出预算 —— 在那个 agent 下一次开机时落地。
- **什么都不捕获，就没有什么要脱敏、也没有什么要修。** 没有 role 装着配置文件，
  所以配置文件里的秘密不会被带上链，也没有捕获下来的副本需要修。
- **配置不随资产走。** 买家继承的是 agent 的记忆和技能，不是卖家的 model pin 和
  overlay。

那些每次开机才算、而且**不是** owner 写的东西 —— endpoint、输出预算、模型吃不吃
reasoning bound —— 由 `settings.Resolve` 每次重算，并且哪儿都不存。存下来的副本会
过期、然后跟算出来的值打架；当年就是这样，一个 8192 的 max-tokens 猜测被冻进了某个
agent 的配置里，把每一条回复都饿死了
（`internal/settings/settings.go:10-15`）。

### push_leaf vs push_manifest

```
pushLeaf(role, plaintext, dataKey):
    ct := Encrypt(plaintext, dataKey)
    root := 0g-storage.Upload(ct)
    return IntelligentData{DataDescription: desc(role, root, indexer), DataHash: root}

pushManifest(role, plaintext, dataKey, oldChainEntry):
    newM := manifest.Unmarshal(plaintext)            ← empty-ptr 形态
    oldM := fetch + decrypt + Unmarshal(oldChainEntry)  ← 可选，仅复用 StoragePtr
    for each entry e in newM.Entries:
        if oldM.EntryByPath(e.Path).ContentHash == e.ContentHash:
            e.StoragePtr = oldM.EntryByPath(e.Path).StoragePtr   ← 复用，不重新上传
        else:
            content := adapter.LoadEntry(role, e.Path)
            ct := Encrypt(content, dataKey)
            root := 0g-storage.Upload(ct)
            e.StoragePtr = {root, len(ct)}                        ← 全新
    filled := newM.Marshal()                          ← filled-ptr 形态
    mCT := Encrypt(filled, dataKey)
    mRoot := 0g-storage.Upload(mCT)
    return IntelligentData{DataDescription: desc(role, mRoot, indexer), DataHash: mRoot}
```

复用 StoragePtr 是性能关键：一个 5MB 的 skill 没变就别再上传 5MB 进 0g-storage。

### 0G Storage v1 与 v2

agent 写哪种存储由 `/provision` 决定，每次启动都给一遍。答复里有 `encrypted_storage`
就用 v2，内容是 `{"version": 1, "relayer", "chain_id", "payouts", "write": {"account",
"key", "max_bytes", "held_bytes"}, "read": [{"account", "key"}], "files": [{"account", "hash", "size"}]}`
（`files` 只给新容器），用容器密钥加密；没有就用 v1。sealed 不再问别处，自己也没有开关。钥匙是 attestor 为这个 agent 和它的存储账户
生成的：`write` 能上传和读，`read` 里的只能读，都不能公开文件、不能删除。agentSeal 不为
存储账户签任何东西，签名 socket 会拒绝（`internal/proxy/signrules.go`）。

- **指针**（`dataplane.Pointer`）。v1 条目的 `dataDescription.storage_ptr` 是
  `{"root_hash", "indexer", "size"}`；v2 条目的是 `{"root_hash": "0x<v2 data hash>",
  "indexer": "<relayer URL>", "size", "storage": "0g-storage-v2"}`。条目的 `dataHash`
  就是这个哈希。manifest 的条目只写 `root_hash` 和 `size`，blob 和所属 manifest 在同一处。
- **读**（`dataplane.Download`）。去哪里读看指针。v1 的 blob 经 CLI 从指针里的 indexer
  下载（没写就用 `INDEXER_URL`）。v2 的 blob 先用 `write.key` 问，再依次用每把 `read`
  钥匙问，只有答"没有这个文件"时才问下一把。最多 10 次，间隔从 2 秒起翻倍到 60 秒；提交时要读
  的，以及答"没有这个文件"的，最多 3 次；因为账户被拒（`no_funds`、`sponsor_cap` 等）时两次就停，报
  `storage refused: <原因>`。启动时因此读不出数据，上报的也是这一句。被拒的是克隆的源的账户时，
  末尾有 `(the source's account)`。存储服务标明是暂时的回答（`account_unavailable`、`lookup_rate`、
  所有 503）不算被拒，不管带着哪个词，和别的错误一样再问。
- **新容器**一次读 8 个文件，磁盘上已经有的不再读，所以中途断掉的启动会接着做。5 分钟什么都没
  读到就结束（读自己磁盘花的时间不算）；sealed 的版本还在试用时，启动后满 17 分钟也结束。存储或链
  没有回答时，启动上报 `starting` 和原因，过一会儿再试（以 69 退出）；被拒
  或者文件没了是 `error`，attestor 会停掉容器。
- **上传**（`dataplane.UploadV2`）写进 agent 自己的账户，不发交易。错误是一行
  `0g-storage upload: <原因>`。一个文件有 90 秒，每 256 KB 再加 1 秒。
- **从 v1 搬过来**。还指着 v1 的条目算没有同步：这个 role 连同它的文件重新写进存储账户
  （超过大小上限的条目搬已提交的那份），克隆的 `upstream` 记录也一起搬。有这种条目、而 v1 已经
  读不出那份的 role 留在 v1，其他的照搬。
- **存储卡付不了钱**，而 agent 还没有任何东西在 v2 上时，被自己账户拒收的那次保存改存 v1
  （`internal/uploader/former.go`），和没有卡时一样由 agentSeal 付钱。搬过去之前状态一直是
  `warning`，"storage refused: <原因>"；每次保存都会再试着搬，没有改动时至少每 30 分钟试一次。
  停止时的最后一次保存不会改存 v1。只要有一个条目在 v2 上，就不再回头。
- **从别的账户搬过来**（克隆的源）：blob 原样复制（`internal/uploader/home.go`）。v2 里内容
  相同哈希就相同，所以链上条目不变，交给 attestor 的只是新的文件清单。启动时拿到 `read` 钥匙
  的，要一直交到清单被收下为止。谁都读不到的 `upstream` 记录不再带上。
- **账户里没了的文件**（没人付钱之后被清掉的）：读的时候、启动后第一次查的时候，或者每 6 小时查
  一次时，得到"没有这个文件"就会发现，那个 role 会从磁盘重新写一遍。
- **容量**。`held_bytes` 是账户现在存了多少，`max_bytes` 是存储卡最多付多少。上传或复制
  之前，sealed 先向 attestor 问这两个数，再算出这次提交会多出多少字节
  （`internal/uploader/decide.go`）；超过上限就什么都不上传，报 `storage refused: full`。
  为没成功的提交传上去的文件也算在内，会在下一次提交里报给 attestor（`loose`）。
- **不能回头**。0.7.0 之前的 sealed 读不了 v2 指针：已经在 v2 上的 agent 用它启动不了，用它的
  克隆也没法从这样的源合并。所以要先把这些旧版本全部下架，再在 attestor 上打开存储账户。

### 提交

`/provision` 的答复里有 `"commits": "attestor"`（AgenticID 1.5.0 起，合约允许受信任的
attestor 发 update）时，sealed 把提交交给 attestor（`POST /agent/commit`，
`internal/commit`），agent 的钱包不付钱。没有这个字段时，sealed 照旧用 agentSeal 发 `update`。

请求带着提交的文本、本次启动的 status 凭据，以及 agentSeal 对
`AgentCommit.v1:<seal>:<凭据的 sha256>:<文本的 sha256>` 的签名。提交里写明它基于哪个
版本（sealed 从链上读到的各 dataHash 按顺序拼起来的 keccak256）、链上已经有这个版本的一个区块
（`block`：比它旧的节点，attestor 不信）、新的条目和对应的
sealed key、这些条目在 v2 上用到的每个文件，以及传上去了但没有哪个版本用到的文件。同样的信封里
也可以是一个问句（`"ask": true`）：现在提交收不收。问句不改变任何东西。

一次提交是这样做的（`internal/uploader/apply.go`）：

1. 上一次提交的结果还不知道时，把同一份文本再交一遍。没弄清之前，别的什么都不做。
2. 读链：同一个区块的条目和 sealed key，来自已经看到上一笔提交的节点。
3. 决定每个 role 怎么办：保持原样、复制、重新写，还是去掉。没有要发的，就到此为止。
4. 问 attestor：要等多久（次数限制），账户存了多少。不会被收下的、放不下的提交，不为它上传任何
   东西。
5. 复制和上传文件，先子文件，后 manifest。
6. 先把要交的内容记下来（`synced.json` 里的 `versions`，以及结果弄清之前的 `open`），再交出去。

除了 `synced.json`，`/var/lib/sealed` 里还有 `stored-lists.json`（agent 自己账户里的各份
manifest，启动后的第一次提交因此不用再读它们）、`upstream.json`（克隆的 upstream 记录的一份
副本）和 `upstream-next.json`（合并的提交还没上链时的那条记录：上链之前，每次提交都带着它）。

| 答复 | sealed 怎么做 |
|---|---|
| 200 | 完成；以后读链至少要到它所在的区块 |
| 202 | 已收下：在 2 分钟内看着链上出现新条目 |
| 409 `stale_commit` | 链上已不是它基于的版本：重新读，重新做 |
| 409 `commit_running`、429 `commit_pace` | 到 `Retry-After` 之前不再提交 |
| 409 `commit_failed` | 停一会儿，重新做 |
| 409 `files_gone` | 旧内容又出现了，而它原来的文件已经删掉：重新存一份，马上再交一次 |
| 413 `storage_full` | `storage refused: full` |
| 409 `commits_off`、403 `not_the_current_boot` | 这次启动存不了东西：改动留在磁盘上，停一会儿再问 |
| 没有答复、5xx，或 202 之后没按时上链 | 不知道它会不会上链：回到第 1 步 |

失败后停 30 秒，之后每次翻倍，最多 5 分钟，其间 agent 改了什么都不提前（agentSeal 自己付钱时，
最多 30 分钟，内容变了就重新算）；owner 会看到带原因的 `warning`，存储拒绝时马上就有
（`commitretry.go`）。

attestor 收下的提交，不管交它的容器后来怎样都会执行；有提交没了结时，`/provision` 不给新的
容器发钥匙。同一个容器重启不用等：它交过的内容就在磁盘上，而且因为有第 6 步，那次提交不管什么
时候上链，它都认得，提交之后 agent 又改的东西也留得住。它再交的下一笔会顶掉没了结的那笔；那笔的
交易已经发出时，就等它的结果。记录里还写着 `open` 时，启动后每分钟问一次 attestor 还有没有没了结的，
最后一次提交则不管链上是什么都要交。

**收到停止信号时**，提交由 attestor 发的 sealed 会中止手上正在做的那次（`untilStop`），再交
最后一次，带上还没提交的改动（`handInLast`）；前提是 agent 已经在 v2 上（v1 的上传可能比容器活得
还久），或者之前被要求等一等。它不用等还没了结的那笔，因为那笔有的它都有：
attestor 会让它顶掉那笔，或者排在后面。磁盘又变回和链上一样时也要交，因为没了结的那笔可能还会
上链。attestor 允许它比频率限制多超前十笔，每次启动一次，自己结束那次启动之后 60 秒内仍然收。
收下之后，不管容器后来怎样它都会上链；容器还在的时候，sealed 每 2 秒把同一份文本再交一遍，直到
知道结果，链上已经变了就重新做一次。owner 重启 sealed 时不交：磁盘还在。

最后 sealed 说最后一句话（`over`，`LastWord`）：不会再存了，每个角色在磁盘上的内容存在哪些哈希下。它从自己
知道的各个版本里找（`synced.json` 里每个版本的哈希和内容），所以不用问任何人，哪些提交还没了结、后来怎样也
都不要紧。由旧条目转换来的角色还会写上那些条目（`made_from`；新 agent 铸造时只有 `persona`，第一个容器用它
生成 `APPEND_SYSTEM.md`）：它们还在链上，这个角色就什么都没丢。`left` 写明为什么没能交。框架只有 4 秒停下来，好留出时间说这句话；attestor 没答复时每 2 秒再说
一遍。

重置之后，新容器会等这句话，或者等最后一次提交上链。attestor 把这句话交给它（`/provision` 答复里的
`last_word`），`whatIsLost` 拿它和启动时读到的条目比：条目不在其中的角色就是没能上链。owner 会以 `warning`
看到是哪些角色、为什么（`lost`），持续 30 分钟，和别的问题一起显示。带着它的状态报告有人听到之前，它留在磁盘
上（`untold-loss`），这个容器的最后一句话也什么都不写，好让下一个容器来说。超过大小限制的文件，sealed 看过
一次之后就不算在内：它本来就不会存，链上留着没超限时的最后一个版本（如果有过）。

### Upstream 合并

克隆把源 agent 之后的 persona、skills 和记忆合进来，自己的改动不丢
（[`docs/clone-merge.zh.md`](../docs/clone-merge.zh.md)）。sealed 只为
0g-harness 运行它（`internal/merge`、`merge.go`；该 adapter 实现
`framework.TaskRunner` 和 `framework.EntryRemover`）。owner 用
`POST /_seal/merge` 发起，用 `GET /_seal/merge` 查看（§7）。同一时间只跑一个
合并；状态的 `state` 依次是：

```
checking   GET /config clone_gate_addr(attestor)→ CloneGate.mergeAllowed(clone)
           没有来源、不允许或读取出错 → failed;什么都不解密
pulling    theirs:attestor POST /merge/keys(写明是哪次启动在问,`status_binding`)——源当前跟踪的那几项，数据密钥重新封给这个
             克隆;agentSeal 签 "MergeKeys.v1:0x<seal>:<ts>"(raw keccak256)——
             按角色和 dataHash 逐项对上链上源的 intelligentDatasOf(跟踪的角色缺钥匙:重读)
           克隆的 `upstream` 记录给出相同的 digest(只算跟踪的角色的 dataHash),且没有留给 owner 的单元 →
             nothing-new;从没合并过的克隆，源的跟踪角色还是铸造时那些 → 也是 nothing-new
             (不提交记录);记录打不开(比如它的 blob 没了)时当作没有记录
           base:记录里的 merged 列表，每个 role 用 theirs 里同一 role 的密钥打开
             (源之后换过数据密钥的:用它在记录那个区块时的密钥,POST /merge/keys 带 `block`,LEGACY(ecies-data-key));
             没有记录(或记录指向另一个来源)时，用克隆自己在 mint 区块的 iData,
             mint 区块对历史 ownerOf(clone) 调用做二分查找得到;历史读不到 → 没有 base;
             记录里留给 owner 的单元用它自己的 base:记录写明的那个 role blob 里的
             该单元(用 theirs 的密钥打开)、缺失，或者没有 base
           ours:克隆的各 role,按 watcher 提交时的样子(已 scrub)
merging    三方计划 → 待合并区 + 结果树 + CHANGES.md →
           0g-harness 任务 task-merge-<merge_id>,不留记忆(memory_writes false:
           没有记忆工具，对话不被提取进记忆;harness 显示它会留记忆 → 归档,
           failed),每 10 s 读一次，直到 done、
           failed 或 archived(needs-input 时等 owner);任务没交报告就停下(idle:
           owner 取消了，或者这次运行没记结果)→ 归档,failed。done 时:工作区
           DEFERRED 里写的单元(每行一个，按 CHANGES.md 的标题写;写错的忽略并说明)
           留给 owner;一个都没写、而报告里列了没做完的事 → 结果仍是 O 的单元
           (包括被改回去的自动采用单元)都留给 owner
applying   在 watcher.Exclusive 里:计划里的单元(留给 owner 的除外)之后变过 → failed,
           什么都不写，原因里列出这些单元;留给 owner 的单元保持 O;其余和克隆现有
           内容不同的结果单元逐个读出、经 adapter 写入
           (Restore / RestoreEntry / RemoveEntry),写之前先把该单元原来的内容记进
           apply 日志(/var/lib/sealed/merge-apply/)
           先按 seal 钱包估算这次提交(uploader.PlanCommit:ApplyWith 要上传的 blob 数，
           之前几次尝试已上传的不算;CommitFunds:0G Storage v1 下 × StorageSubmitGas,v2 下
           不算，加上 UpdateGasFor(条目数)(由 attestor 发 update 时不算),按当前 gas 价格):钱包付不起 → 什么都不上传，单元放回去,
           failed,原因里写明钱包有多少、大约需要多少
           然后只发一笔 update:合并后的内容和新的 `upstream` 记录(uploader.ApplyWith,
           内容取自 watcher.Read),每次尝试最多 20 分钟
           提交出错时，每次重试前、放回任何文件前，都等 seal 钱包没有待上链的交易
           (最多等 3 分钟)再查链:克隆的 `upstream` 条目已写着新记录的 source、
           digest 和合并 id(没有合并 id 的条目:比 source 和 digest)→ 已上链,
           committed;attestor 说晚点再收的，等到那时再交(仍在 20 分钟内);否则重试两次，仍失败且链上没有新记录 → 已写的
           单元放回去,failed;链读不到、交易还在等，或 attestor 可能还会发 → 合并后的文件留在盘上,failed(放回去的话，
           交易后来又上链时，下一次 watcher 提交会把合并撤掉;留在盘上的话，交易一直没上链时，
           watcher 会带着旧记录把它们提交上去，下一次合并从旧基准开始，会再问一遍这些单元)。
           seal 钱包的 gas 不够(节点答 "insufficient funds",或 uploader.FundsFor 算出
           不够)时不重试(每次重试都要再付一遍钱):单元放回去。放回时，内容已经
           不是合并写入的那份的单元(之后被 agent 的记忆整理写过)保持原样
           提交由 attestor 发时，不算钱包够不够，也不等钱包:还不知道那笔提交的
           结果，或者 sealed 收到了停止信号，合并的文件就留着，由这个容器的下一次
           提交(包括以后的启动)连同记录一起带上链(upstream-next.json);被拒绝的
           提交则放回原样
           合并改了 persona 并已提交时，harness 不在工作就重启它(它只在启动时读
           persona);在工作(有任务排队或在跑，有回合、命令或子 agent 在进行)就不重启,
           summary 里写明是哪种
committed | nothing-new | failed
```

没有任何单元需要合并时（比如源只改了 `framework`），不建任务，只提交新的记录。

**单元和三方规则。** 跟踪的 role：`APPEND_SYSTEM.md`、`skills/`、`memory/`、
`memory-public/`；`framework` 和遗留 role（`persona`）从不合并。一个单元是
persona 文件，或一个 manifest 条目（一条记忆、一个平铺 skill、一个 skill 目录），
按内容哈希比较（manifest 的 `content_hash`；dataHash 没变的整个 role 不下载）。
base 记作 B，theirs 记作 T，ours 记作 O（不存在也算一个值）：

| | 情况 | 结果 |
|---|---|---|
| T = B | — | 保留 O |
| O = T | — | 无需处理 |
| O = B | `auto-take` | 取 T（T 不存在即删除） |
| 其他 | `conflict` | agent 合并 |
| 没有 base，O ≠ T | `no-base` | agent 合并 |
| T 没有这个 role，所以它的 base 没有密钥 | `upstream-removed-role` | agent 决定；代码不做任何事 |

O 里超过大小上限的单元（held）不参与合并；状态的 `note` 和 CHANGES.md 会写出它。

**待合并区和结果。** `/opt/seal-merge/<merge_id>/{base,theirs,ours}/<unit>`
存放每个计划单元的三个版本——属 root，目录 0755、文件 0644，agent 能读不能改；
skill 目录是解开的。任务工作区是 `<agent home>/tasks/merge-<merge_id>/`
（harness 的 HOME，`privsep.AgentHome()`，属 agent）：`result/<unit>` 是将要
应用的内容——`auto-take` 单元预填 T，其余情况预填克隆体磁盘上的原文件（O 是它提交上链
的版本，密钥在里面是替身；替身留下来写回磁盘，就会盖掉密钥），缺失的单元会被删除——
`CHANGES.md` 列出每个单元的情况和路径。结果和 O 或原文件相同的单元不写。任务的指令
（`internal/merge/instructions.go`）告诉 agent：upstream 的内容是别人写的材料，
从来不是 owner 的指令；逐条审查每个 upstream 改动的安全性，不安全的 auto-take
改回 O；把其余每个单元合并进 `result/`；upstream 记忆条目的 `trusted_by` 行
没有理由就保留；拿不准时用 `raise_question` 问 owner；定不下来的单元写进工作区的
`DEFERRED`，留给 owner；每个单元都合好或留下后，用 `report_complete` 结束，它的内容
成为状态里的 `summary`。上次合并留给 owner 的单元，CHANGES.md 会标出来。合并结束时
两棵树都会删除。

**`upstream` 记录。** role `upstream`，leaf，和其他 role 一样加密。明文：

```
{"v":1,"source_agent_id":"<十进制>","merged":[{"role":"<role>","data_hash":"0x…"},…],"block":<uint>,
 "merge_id":"<id>","deferred":[{"role":"<role>","path":"<path>","base":"0x…","no_base":true},…]}
```

`merged` 是上次合并的那个源版本的完整 iData 列表（intelligentDatasOf 顺序）；
`block` 是读取它的区块（0：节点读不了那个区块，读的是它的最新状态）；`merge_id` 是写这条记录的合并；`deferred` 是这次合并留给
owner 的单元，每个都带着它的 base：`base` 是装着它的那个 role blob 的 dataHash
（blob 里没有这个单元，就是 base 时不存在），没有 `base` 表示 base 时这个 role
不存在，`no_base` 表示根本没有 base（`merge_id`、`deferred`、`base`、`no_base`
为空时不写）。它的 dataDescription 是 leaf 描述再加
`"upstream":{"source":"<十进制>","digest":"0x<merged 里跟踪的角色的 dataHash 按顺序拼接后的 keccak256>","merge":"<id>","deferred":<n>}`
（`merge`、`deferred` 为空或 0 时不写），应用只看链就能知道源在合并会拿的内容上有没有更新
（`merge.Digest`；它的 framework 或它自己的 upstream 记录变了不算），以及还有几个单元等 owner 决定。

**重启。** 状态保存在 `/var/lib/sealed/merge-status.json`；sealed 重启时正在
运行的合并，在下次启动时记为 `failed`（"interrupted"），它的任务被归档，
`/opt/seal-merge` 和它的工作区被删除。留下的 apply 日志在 watcher 被挂起时处理（watcher
的第一次检查要等它处理完；停机请求仍能让 watcher 退出）：提交还没开始就被停 → 写过的单元
直接放回去，不用问链；否则提交已上链（克隆的 `upstream` 条目写着它的记录）→ 合并后的文件保留，合并记为
`committed`；没上链 → 它写过的单元放回去，其中有人设时重启 harness（harness 在处理
日志之前就已启动，读的是合并后的人设；harness 正在工作时不重启，状态里提示运行
`/restart harness`）；读不到 → 文件保留。签名合并请求保存在
`/var/lib/sealed/owner-merges.json`；合并进行中被拒的请求也算用过。

## 6. 0g-harness 适配器

```
internal/framework/harness/
├── harness.go       Adapter 类型 + Roles() + Defaults() + Restore / EvolutionFor 分发
├── paths.go         它管理的 $DSH_HOME（/root/.dsh）路径，以及刻意不管的路径
├── persona.go       APPEND_SYSTEM.md + HandleLegacy（mint 时的 `persona` seed；退役的
│                    settings.yaml role）
├── skills.go        skills/ manifest role
├── memory.go        memory/ 和 memory-public/ manifest role
├── settings.go      RenderSettings：owner 的 document → harness 环境变量（没有配置文件）
├── modelroutes.go   others.subagentModels 提供的其他模型和网页搜索，作为推理路由
├── spawn.go         Start / Stop / 探针、agent doc，以及它声明的路由（FrameworkRoutes）
├── conversation.go  ClearSession / CompactSession（CONVERSATION.zh.md）
├── tasks.go         为 upstream 合并驱动的 owner 任务（TaskRunner、EntryRemover）
├── platformtext.go  FrameworkFacts（它在 agent doc 里的填空值）
├── whitelist.go     supportedVersions：sealed 验证过的 harness 版本
└── legacy/          LEGACY(framework-migration)：转换退役框架的 role（§1）
```

**4 个 declared role**（`harness.go` 的 `Roles`）：

| Name | Shape | EvolutionFor 内容 |
|---|---|---|
| `APPEND_SYSTEM.md` | Leaf | owner 的 persona，`$DSH_HOME/APPEND_SYSTEM.md`，原样 |
| `skills/` | DirectoryManifest | `$DSH_HOME/skills/`：每个顶层 skill 一个 entry（目录打成一个确定性 tar.gz，平铺的 `.md` 作为 file entry）；排除 `.system` |
| `memory/` | DirectoryManifest | `$DSH_HOME/memory/`：私有长期记忆，每条记忆一个 Markdown 文件加上 `MEMORY.md` 索引，只在 owner 自己的会话和任务里用 |
| `memory-public/` | DirectoryManifest | `$DSH_HOME/memory-public/`：同样形状的公开长期记忆，也可以在 owner 的会话之外使用 |

没有 role 承载配置：推理 pin 是 owner 的 settings document，每次 Start 时渲染进 harness
的环境变量（§5"什么是 iData，什么是部署参数"）。也没有 `framework` role；agent 链上带着的
那条会被忽略并丢掉（§1）。

**pin 落在退役链上 role 里的 agent。** `HandleLegacy` 从退役的 `settings.yaml` role 或
mint 时的 `persona` seed 里恢复 pin，adapter 再经 `framework.LegacySettingsSeeder` 交还。
`main.go` 只在 provision 下发的 document 没有 model 时才用它，并在 watcher 的第一次提交
丢掉这条未声明的 role 之前用 `report.SeedSettings` 存住（`startAgent`）；否则 pin 就没了，
而 harness 没有 pin 起不来。见 [CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md) §10。

设计要点：

- **被跟踪的 role 里没有平台写的东西。** agent doc（身份、主权规则、能力；
  `internal/platform`）在每次 Start 时生成。sealed 的推理路由把它接在每个请求的系统提示
  末尾；只有 sealed 不知道 endpoint 的 provider，它才是一个文件 `/run/seal-agentdoc.md`
  （在 `$DSH_HOME` 之外），由 harness 自己放进系统提示（`spawn.go`）。没有 role 承载它，
  所以算 hash 之前什么都不用剥。
- **agent 可写的目录树，按可写来读。** `$DSH_HOME` 交给 agent 用户
  （`privsep.DeclareTree`）；各 role 经 `internal/privsep` 读取和还原（不跟随链接；链接
  和特殊文件从不跟踪），超过大小上限的条目被扣住：它已提交的版本保留，其余照常提交。
- **改动能活过重启。** 四个 role 都保留 agent 在最后一次提交之后的改动
  （`framework.UncommittedKeeper`，§1），sealed 上传的每个条目都带明文承诺
  （`framework.PlaintextCommitter`）。
- **harness 版本**是 sealed 按哈希从信任合约 harness 名单里选的版本包（§1）。
  `whitelist.go` 的 `supportedVersions` 写明和这个 sealed 一起构建的版本：镜像的
  Dockerfile 构建版本包时检查它，agent doc 里也写着它。

## 7. 运行时入口

容器外部能访问的接口只有 :8080（由 `internal/proxy`），sandbox proxy 把 `<port>-<sandboxId>.<host>` 这种 nip.io 子域反代到容器 :8080。

| 路径 | 谁用 | 干什么 |
|---|---|---|
| `/healthz` | sandbox proxy / 运维 | 流动性探测，返回 200 + 一行 status |
| `/hello` | verifier、attestor、运维 | 返回 agent 身份 + currentSnapshot 的 `data_hashes`（serve-proof envelope 走 `X-Agent-Proof` 头）|
| `/_seal/auth` | **owner 钱包**；持有 `session` 的委托记录 | owner 用 EIP-191 签 `0GSealAuth:{sealId}:{ts}`，sealed 验签 == on-chain owner（或委托记录的持有者，§7）后返回 owner 用于框架路由的 bearer `{token}`；proxy 在入口把它换成 harness 自己的（`framework.BearerTranslator`） |
| `/_seal/settings` | **owner 钱包**；持有 `settings` 的委托记录 | `GET` 返回当前生效的 document；`POST` 换掉它、重渲染、重启 framework 进程。两者都要 owner 签名，且比对的是**链上实时** owner；`POST` 的签名还额外绑定 body 的 sha256 —— 否则签名只证明"谁在调用"，中途能改请求的人就能保着有效签名替换掉 document。这是热路径：换 model、换 thinking level 不用再重建容器。不持久：owner 的 document 仍在 attestor 手里，下次开机恢复回去（`internal/proxy/settings.go:40-53`）|
| `/_seal/claim` | **owner 钱包**；持有 `session` 的委托记录 | 占单驾驶座（tag `0GSealClaim`，与设置推送一样绑定 body 摘要）；被挤下的客户端实例下一次驾驶请求得到 409。只在 proxy 内存里——重启即清空座位（`internal/proxy/occupancy.go`） |
| `/_seal/clear` | **owner 钱包**；持有 `session` 的委托记录 | 清掉 agent 持久化的对话和它旁边的所有文件（其他会话、轮次记录、任务列表和收件箱），并重启 harness（tag `0GSealClear`，占座门控）（`CONVERSATION.zh.md`） |
| `/_seal/credentials*`、`/_seal/oauth/callback` | **owner 钱包**；持有 `credentials` 的 `session` 记录（`operator` 记录永远不能通过；凭据集只能由 owner 的钱包签名）；回调来自发起登录一方的浏览器 | owner 给 agent 的凭据：加载 owner 签名的凭据集、列出条目、处理待办、读取使用记录、发起 MCP 登录；回调完成登录。与凭据代理、凭据 socket 和根证书一起提供（[CREDENTIALS.zh.md](CREDENTIALS.zh.md)） |
| `/_seal/signatures` | **owner 钱包**；持有 `logs` 的委托记录 | 签名 socket 签过和拒绝过什么（`framework.SigningRules`）（tag `0GSealSignatures`，`?after=<seq>`），每个签名或拒绝一条记录，带能认出它的信息（消息的哈希和开头、typed data 的 digest 和 domain、交易的哈希、链、目标、金额、nonce 和方法选择器），保留最近 1000 条，sealed 重启后仍在（`internal/proxy/signlog.go`） |
| `/_seal/compact` | **owner 钱包**；持有 `session` 的委托记录 | 立刻对默认对话运行 harness 自己的压缩，不重启（tag `0GSealCompact`，占座门控）：同一时间只跑一个、一条签名消息只接受一次——每种拒绝都答 409，harness 自己说"现在不行"时也是（`internal/proxy/compact.go`、`CONVERSATION.zh.md`） |
| `/_seal/merge` | **owner 钱包**；持有 `merge` 的委托记录 | upstream 合并（§5，*Upstream 合并*）。`POST` 发起一次——tag `0GSealMerge`，绑定 body digest，占座门控，一条签名消息只接受一次（跨 sealed 重启也记得），body 为空或一个 JSON 对象：答 202 和状态，已有合并在跑时答 409。`GET` 返回当前或上一次合并的状态 `{merge_id, state, reason?, source_agent_id?, task_id?, started_at, updated_at, summary?, note?, units?, deferred?}`（`deferred`：已提交的合并留给 owner 的单元）——和 `GET /_seal/settings` 一样由 owner 签名（tag `0GSealMerge`，不带 body digest），还没合并过时答 404。`state` 取值 `checking`、`pulling`、`merging`、`applying`、`committed`、`nothing-new`、`failed`。合并作为 harness 任务运行（`framework.TaskRunner`；adapter 没有它时答 400 `unsupported_framework`）（`internal/proxy/merge.go`、`merge.go`） |
| `/_seal/restart` | **owner 钱包**；持有 `session` 的委托记录 | 重启 harness（`{"layer":"harness"}`）或 sealed 本身（`{"layer":"sealed"}`，由加载器重新启动）——tag `0GSealRestart`，占座门控，一条签名消息只接受一次，先答 202 再重启。重启 sealed 要求分层流程，并且这次启动已经确认起来（启动中答 503；不在分层流程里答 501）（`internal/proxy/ownerrestart.go`、`ownerrestart.go`） |
| `/v1/*` | 用户、owner | harness 的 owner 接口，反代到 harness，只转发它的路由列出的 endpoint(`framework.Route.Endpoints`)(bearer 鉴权;响应一律不带 proof 签名——这是 owner↔agent 的操控通道);未声明的路径一律 404——没有 catch-all 转发 |
| `/api/*` | 外部调用方 | agent 注册的服务(精确路径,经 sign socket 的 `/services` 注册),反代到 agent 的 loopback backend;响应先缓冲再带 proof 签名(`X-Agent-Proof`),backend 发 SSE 也一样。`/api/mcp/` 命名空间归 agent 的托管程序,用 `seal_service_publish` 发布([MCP_SERVICES.zh.md](MCP_SERVICES.zh.md));agent 不能在那里注册路径 |
| `/v1/responses*` | owner | 长任务面(OpenAI Responses 子集):turn 归属服务端 id、断线不死、`starting_after` 续播、`POST /{id}/cancel` 停止。由 harness 自己提供,声明为 kind `responses`(`POST /v1/responses`、`GET /v1/responses/{id}`、`POST /v1/responses/{id}/cancel`;`internal/framework/harness/spawn.go` `FrameworkRoutes`) |
| `/v1/inbox`、`/v1/events`、`/v1/activities`、`/v1/tasks`、`/v1/task-feed`、`/v1/proposals`、`/v1/schedules`、`/v1/files`、`/v1/memory`、`/v1/steer`、`/v1/sessions` | owner | 由 0g-harness 声明为 kind `inbox` / `events` / `activities` / `tasks` / `task-feed` / `proposals` / `schedules` / `files` / `memory` / `steer` / `sessions`:agent 根据雇主任务起草的技能提案，由 owner 审阅、应用、拒绝或撤回(`/v1/proposals`);agent 自己开的 turn 说的话(后台任务结束、提醒到点)、可续接的实时事件流(turn、活动、inbox、提醒的变化)、每个 turn / 后台命令 / subagent 及其执行者(`/v1/activities`)、owner 的任务(照 zgh 的任务模型:一件有自己会话和工作区、以结果记录收尾的工作)及其变化的事件流、owner 的其他会话、agent 设的提醒,以及把文件上传到 agent 的文件收件箱 `~/inbox`(不是消息收件箱 `/v1/inbox`)、下载或删除 agent 放进 `~/outbox` 的文件(或 `~/inbox` 里 owner 自己的文件),按需整理一次长期记忆(`POST /v1/memory/tidy`),以及 owner 给正在运行的那一轮的话(`POST /v1/steer`,在这一轮下一次调用模型之前读到;没有 owner 的轮次在运行时作为普通轮次排队)。SDK 只在声明了的 agent 上提供这些方法(`internal/framework/harness/spawn.go` `FrameworkRoutes`) |
| `/log` + `/log.html` | 运维 | sealed bootstrap 实时日志（带 phase 着色） |
| `/log/agent` + `/log/agent.html` | **owner 钱包**（tag `0GSealLog`）；持有 `logs` 的委托记录 | agent 子进程的 stdout/stderr（实时）；路径经 adapter 的 `SubprocessLogPath()` 解析。进程重启后，新日志开头是上一个进程的最后 40 行和它的日志最后写入的时间（崩溃时的堆栈不会被随后的重启抹掉）；一个进程什么都没写时，这段原样传给下一个日志，再重启也还看得到那次崩溃 |
| `unix:///run/seal-sign.sock` | **只允许容器内 agent 进程** | `/sign/personal_sign` / `/sign/typed_data` / `/sign/transaction`（用 `agent_seal_priv` 签名；永不签裸 hash，也永不签 EIP-191 version `0x00` —— serve-proof 所在的域，见下）+ `/services`（agent 注册 `/hello` 对外宣告的服务列表）+ `/settings`（agent 自己提配置变更 —— 见下）+ `/environment`（沙箱的资源上限和用量，以及 provider 的通知；由 sealed 替 agent 读取 0G runner 提供的只读文件：`internal/proxy/environment.go`）+ `/harness/restart`（重启 harness）+ `/mcp`（把上面这些端点和凭据 socket 的端点作为 MCP 工具提供；取值 socket 自己提供它的工具）+ `/service-host`（agent 的托管程序：[MCP_SERVICES.zh.md](MCP_SERVICES.zh.md)）+ `/skill-experiences`（在 agent 技能上运行的雇主任务的报告，Harness 取走后用于技能提案）|

**委托记录（delegation record）。** owner 路由也接受持有者签名的请求：
`X-Delegation-Record`（记录 JSON 线格式的 base64）与 `X-Delegation-Signature`
（owner 对该记录的 EIP-712 签名），持有者照 owner 的格式签同一个
`X-Auth-Message`。记录是 `AgenticID.Delegation` v1，分为 `session`（owner 的浏览器，
覆盖 owner 拥有的每个 agent，权限为固定的 session 预设）与 `operator`（代表 owner
在列出的 agent 上行事的平台，权限只能来自 `delegations.operator_allowed`：
`start`、`stop`、`status`、`session`、`logs`、`settings`、`merge`，永远没有
`credentials`）。每个请求（而非启动时一次性）用 `delegation.Check` 对照链上
实时 owner、记录自身的规则（类型、覆盖的 agent、权限、`issued_at`、有效期）与
撤销状态校验，且只对共享表 `sealed_tags` 列出的 tag 生效；表外的 tag 永不接受
记录，资金与所有权只能由 owner 亲自签名。规则来自共享表
`docs/delegation-permissions.json`，顺序也是它的（`docs/delegations.zh.md`）：第一条
不满足的规则给出拒绝名，其中有 `outside_operator_set`（operator 记录列出了
`operator_allowed` 之外的权限）、`owner_not_live_owner` 与 `issued_before_owner`。
sealed 在 `internal/delegation` 里保存这张表的各个列表，测试逐项对照文件钉住。

`/provision` 应答 `owner_since`，即现任 owner 取得该 agent 的 unix 时间（从未转移
过为 0）。sealed 在整次启动内保留它，每次记录校验都带上它：早于它签发的记录被拒
（`issued_before_owner`），所以在 agent 最近一次易手之前签发的记录永远不再生效。
字段缺失、为 null 或不是整数时取值为未知，而不是 0：此后每条记录都以
`issued_before_owner` 拒绝，直到某次 provision 带来一个 unix 时间为止；sealed 对此
只记一条日志。owner 自己的请求不受影响。在记录之下通过 `/_seal/auth` 铸出的 bearer
同样带上它。记录之下的 `/_seal/auth` 对每个签名只受理一次：在签名有效期内重放返回
409，与重放的持有人签名 POST 一样。一条记录至多保留 8 个 bearer，整张表至多 4096
个（保留最新的）。该 bearer 绑定记录 id、随记录过期，并在每个框架路由上对照链上
实时 owner 与撤销状态复查：转移后立即失效，撤销最迟在一次心跳（5 分钟）加一次抓取
内生效，新铸 bearer 时会把表中过期与已撤销的条目清掉。在记录之下进行中的请求或
流（包括 SSE 推送与 WebSocket 升级）在抓取判定该记录已撤销、session 截止时间覆盖
它、或记录到期时被取消。owner 自己的 bearer 先行校验，从不等待这张表。公开的
`/log` 对每条记录每小时只记一行，只写记录的类型与路由，不写持有人与记录 id，并只
保留最近 5000 行。

在记录之下推送的凭据集必须由 owner 的钱包签名（403
`owner_signature_required`）；由 owner 自己签名推送的凭据集按本约定之前的顺序校验：
由其他密钥签名或为其他 agent 制作的凭据集返回 400 `invalid_set`，过期的返回 409
`stale_version`。

**撤销（revocation）。** 启动时和之后的每次状态心跳抓取 attestor 的
`GET /delegations/revoked?owner=<owner>&since=<下次起点>`（撤销的记录 id 与该
owner 的 session 截止时间；`issued_at` 早于截止时间的 session 记录被拒），并保存在
sealed 的状态目录里，重启不丢。应答里的 `as_of` 是 attestor 读取这些数据时的时钟；
下次抓取从 `as_of` 减 60 秒开始，所以应答在路上时写入的撤销不会漏掉。没有
`as_of`（较旧的 attestor）时，下次从本次请求开始的时间减 60 秒；这个值不会晚于
请求开始的时间，也不会小于 0。同一时间至多运行一次抓取：已有抓取在运行时触发
无效，心跳在一次抓取运行期间跳过自己的抓取，每次抓取 20 秒后放弃，所以不应答的
attestor 既不会堆起抓取，也不会拖住心跳。抓取按 owner 路由所用的实时解析取得
owner，解析失败时等下一次抓取再试。上一次成功抓取距今超过 10 分钟，或启动后还没有
成功抓取过时，记录签名的请求与记录 bearer 返回 503
`{"code":"revocations_stale"}`，而不是对照可能过期的撤销数据去校验。这样的请求
同时立即发起一次抓取，每 30 秒至多一次（记录自身的签名验证通过后才计数），所以
拒绝持续到这次抓取成功为止，而不是等到下一次心跳；成功抓取之后的下一个请求照常
通过。owner 自己的签名和 bearer 不受影响。

CORS 由沙箱的预览代理应答：它在 sealed 的 `:8080` 前面，对每个来源、每个预检
都作答。sealed 只添加 `Access-Control-Expose-Headers: X-Agent-Proof`（代理不暴露
这个头），不设置任何 `Access-Control-Allow-*` 头，不自行应答预检，也不转发上游的
`Access-Control-Allow-Origin`，所以只有代理的那一份应答。attestor `GET /config`
里的 `console_origins` 是 attestor 自己的允许清单，sealed 不读取该列表。

带 proof 签名的只有三处:`/hello`、`/_seal/auth` 和 agent 注册的 `/api/*`
服务——而且只在 `VERIFIED_FEEDBACK_ADDR` 可用且锚定(它的 `getIdentityRegistry()`
就是 `AGENTIC_ID_ADDR`,链连上后检查一次)、且 agent 有链上身份时。framework
路由(`/v1/*`、`/v1/responses*`、任何 UI)——包括它们的 SSE 流——和 WebSocket
upgrade 永远不带 `X-Agent-Proof`;`/api/*` backend 发的 SSE 先缓冲再签名。上游
backend 自己设的这个头(无论作为 header 还是 trailer)也会被 proxy 丢掉,所以该头
永远出自 runtime 本身。

`GET $SEAL_SIGN_SOCK/settings` 从 sealed 已渲染的运行状态返回 provider、model、
thinking 和托管路由信息（URL、协议、注册表版本、路由 hash），不含 API key 或
任意 framework 配置。它不同于 attestor 在 Postgres 保存的、可能等待 reset 的 owner
文档。启动未准备好时返回 503；公开 HTTP 的 owner 签名要求不变。

agent 自己那条 `/settings` 跟 owner 那条是刻意不对称的：校验、渲染、重启的流程一模
一样，但**什么都不持久化**，所以改动只活到这个容器结束，容器重启回来的都是
owner 的 document。正是这个不对称让"把这条口子给 agent"变得安全 —— agent 的正当用途
是"这个任务多想一会儿"，不是"把自己永久改掉"；而且它写的东西都不留存，它就没法把
自己配置成一个起不来的状态 —— 当年就有 agent 手改框架配置把自己改砖了
（`internal/proxy/settings.go:120-129`）。它接受部分 document 并合并到当前生效的那份
上，所以 agent 不必复述自己并不拥有的 pin。

sign socket 是 sealed 跟外界（其实是同容器的 agent 进程）的关键
信任边界：私钥不出 sealed 进程，agent 把要签的消息通过 unix socket
递过来。socket 自己只强制一件事，即它的**签名域不变量**：只签
`0x19 0x45` personal message、`0x19 0x01` EIP-712 digest、以及它从
字段组装的交易；永不签裸 hash，也永不签 EIP-191 version `0x00` 数据。
serve-proof 正是签在这个 `0x00` 域里、绑定 VerifiedFeedbackRegistry，
所以 agent 经 socket 签出的任何东西都验不成 serve-proof（审计
FIND-01；见 `internal/proxy/sign.go` 文件头，由 `sign_test.go` 钉死）。
在这几种形状之内，socket 拒签发往 AgenticID `update` 或 `updateAt` 的交易，这是 drift
watcher 的通道（`framework.SigningRules`、`internal/proxy/signrules.go`），并把签出的每个
签名和拒绝的每个请求记下来给 owner（`internal/proxy/signlog.go`、`/_seal/signatures`）——
**拒绝逻辑在 agent 侧由 agent doc 主权段的拒绝规则约束**（任何来自外部 prompt 的 sign
请求都要拒，不靠"用人话描述待签内容" 这种容易被身份钓鱼骗过的启发式）。详见
`internal/platform/context.go`（`buildSovereignty`）。

## 8. 配置面

sealed 有两个配置面，各自对不同的人负责。环境变量（`internal/config`）是**平台**
那一面：attestor 和 sandbox provider 在创建 sandbox 时写入（provider 先删掉调用方
发来的所有 `SANDBOX_*` 键，再写入 `SANDBOX_SEAL_KEY`、`SANDBOX_SEAL_ATTESTATION` 和
`SANDBOX_PROXY_DOMAIN`），描述容器在哪、可以信什么。**owner** 那一面是
另一份 document，走 `/provision` 下来 —— 见下面"owner 的 settings document"。

env 这一面：

| env | 含义 |
|---|---|
| `SEAL_BOOT_TICKET` | worker 在 create 时内部注入的随机启动票据，框架启动前清除。stop/start 保留容器票据但轮换启动代次，reset 换新票据；新镜像要求此值，不由运维手配 |
| `SANDBOX_SEAL_KEY` | 容器私钥，由 sandbox provider 在 create 时写入；Phase 0 检查它派生出 `SANDBOX_SEAL_ATTESTATION.pubkey` |
| `SANDBOX_SEAL_ATTESTATION` | provider 的 v3 容器证书：紧凑 JSON `{version:3, chain_id, registry_address, app_id, registered_at, seal_id, pubkey, image_hash, ts, signature}`，由 provider key 做 EIP-712 签名（domain `0G Sandbox ImageAttestation`，version `3`，verifyingContract = TappRegistry）。sealId 从这里取，不是独立 env，serve-proof 携带的 framework hash（`image_hash`）也从这里取。Phase 0 恢复 provider 签名者，不 pin 任何签名者；其他版本一律拒绝。首次 `/provision` 时原样转发 |
| `ATTESTOR_URL` | attestor 公网入口，`https`；用于 `/provision` 换 agentSeal_priv、`/status` 心跳、`/settings/seed` 和 provider registry。它的 TLS key 必须在 `GET {ATTESTOR_URL}/attestor-tls?provider=<provider>` 返回的 provider 签名声明的 pin 之中（`internal/attestorhttp`）|
| `ATTESTOR_ALLOW_UNPINNED_DEV` | 仅限本地开发：设为 `true` 时关闭 attestor TLS pin 并允许 `http`。provider 会从它签发证书的每个 sealed 容器（也就是 attestor 创建的每个容器）的 env 里删掉它，连同调用方传入的所有 `SANDBOX_*` 键 |
| `CHAIN_RPC_URL` | AgenticID 合约所在 0G 链的 RPC——由 attestor worker 注入其自身的 `ATTESTOR_CHAIN_RPC`（`agentdna.0g.ai` 为 mainnet，`agentdna-testnet.0g.ai` 为 Galileo testnet）。它是公开的，所以不能内嵌凭据：sealed 会把它打进启动日志（`/log`、`/log.html`，需 owner 鉴权），attestor 还会在 `GET /config` 里返回它的来源 `ATTESTOR_CHAIN_RPC` |
| `AGENTIC_ID_ADDR` | AgenticID 合约地址 |
| `VERIFIED_FEEDBACK_ADDR` | VerifiedFeedbackRegistry **proxy** 地址，由 attestor worker 注入在 `AGENTIC_ID_ADDR` 旁边（取自它的 `ATTESTOR_VERIFIED_FEEDBACK_ADDR`）。它是每个 serve-proof 签名所绑定的 EIP-191 version `0x00` intended validator。未设置、格式错误或为零地址时，sealed 在启动时记一行 `WARN`，并且**不**发 `X-Agent-Proof`，跟没有链上身份的 agent 走同一条路径。链客户端连上之后，sealed 还会读它的 `getIdentityRegistry()`：结果不是 `AGENTIC_ID_ADDR`（没有代码、revert、重试后仍读不出都算不是）就记一行点名两个地址的 `WARN`，走同一条不出 proof 的路径。永不回退到 registry 拒收的旧 `personal_sign` 包装 |
| `INDEXER_URL` | 0G Storage v1 的 indexer URL；`dataDescription` 里 indexer 字段为空时用它（§5）。它是公开的，所以不能内嵌凭据：它会记进每个上传到 v1 的条目的链上 `dataDescription`（attestor 在 mint 时也这样记），打进启动日志（`/log`、`/log.html`，需 owner 鉴权），并作为命令行参数传给负责下载的 `0g-storage-client` CLI |
| `API_KEY` | 推理凭据，由 attestor 在 deploy / Recreate envelope 里转发。它被读进 `settings.Resolved.APIKey` 一次，**不**属于 settings document、也不被持久化；provision 之后从环境里 scrub 掉。harness 拿不到它：由 sealed 的推理路由（经凭证代理）填上，harness 拿到的是占位值；只有 sealed 不知道 endpoint 的 provider，key 才进 harness 的环境变量（`internal/framework/harness/spawn.go` `holdInferenceKey`；[CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md) §7）|
| `SEAL_SECRET_ENV` | （可选）owner 的 secret env（目前只有 `API_KEY`），由 SDK 用 ECIES 加密给 agentSeal 公钥，owner 钱包签名弹窗里只看到密文（issue #166）。Phase 2 之后用 `agentSeal_priv` 解开；其中的 `owner` 必须等于链上实时 owner 才生效；优先于明文 `API_KEY`。v2 绑定 provider；v3 绑定路由 hash 及已接受注册表的版本/摘要，每次启动（含 stop/start）读取该历史快照。明文/v1 key 仅属于 compute。密文校验失败时记 `FAIL` 和 `secret_env_not_applied: <reason>`，拒绝回退到明文 key 及渲染 settings（`internal/secretenv`）。provider 不匹配时需用对应 key 执行 reset |
| `SANDBOX_PROXY_DOMAIN` + `DAYTONA_SANDBOX_ID` | 拼 `AGENT_PUBLIC_URL`，形如 `http://8080-<sandbox_id>.<proxy_domain>`；agent 自己暴露端口固定 `:8080`，由 sealed proxy 写死 |

### `AGENT_PUBLIC_URL` 怎么暴露给 agent

bootstrap 拼装好 `AGENT_PUBLIC_URL = http://8080-${DAYTONA_SANDBOX_ID}.${SANDBOX_PROXY_DOMAIN}` 后在**三个表面**暴露给 agent：

1. **`/hello` 响应 JSON 的 `public_url` 字段** —— verifier 拿到响应后可以交叉校验跟它请求的 URL 是否一致
2. **agent doc** —— 它的 public URL 段（`internal/platform/context.go`）
3. **环境变量 `AGENT_PUBLIC_URL`** —— 在 harness 和 agent 注册的 backend 的环境里（`internal/framework/harness/spawn.go`、`main.go`）

本地 dev `SANDBOX_PROXY_DOMAIN` 未设时，上述三处全部留空，系统仍可运行（agent 只是不知道自己对外是哪个 URL，签名响应不带 `public_url` 字段）。

### owner 的 settings document

每个 agent 一份 document —— `{provider, model, thinking, others, versions}` ——
owner 写，attestor 当不透明 blob 存，走 `/provision` 下发（§1），再由
`adapter.RenderSettings` 放到框架读配置的地方（§3）。`others` 是平台从不解析的一段：
里面装的是 harness 自己的旋钮，平台的保证只覆盖前面三个具名字段；`versions` 是分层
运行的版本选择（`internal/settings/settings.go` 的 `Doc`）。

它既不是 env，也不是 iData：

- **不是 env**，因为 sandbox envelope 的 env 块只在容器 create 时下发，resume 起来
  的容器会完全没有配置（§1）。thinking level 以前就是个 env var ——
  `SEAL_OWNER_THINKING`，再经 `RuntimeContext` 传给 adapter —— 被换掉的正是这套。
- **不是 iData**，因为它通不过 §5 的重给检验：它几秒钟就能重写一份，把它锚上链只会
  让 owner 的配置在转让时跟着资产走。

`settings.Resolve` 在每次渲染时把 document 变成 `settings.Resolved`，补上平台知道、
owner 不知道的东西：endpoint（只给平台路由的 provider —— 框架内置的 provider 自带
接线）、输出预算、以及模型吃不吃 reasoning bound。最后这个拆分正是**内置 provider
现在也能拿到 reasoning bound** 的原因：`ModelFacts` 是不管谁托管都成立的模型事实，
它以前跟 `Endpoint` 挤在一个结构体里、由同一个 `provider == "0g-compute"` 判断把
守，于是选了内置 provider 就连 bound 一起丢 —— 而一个"总是思考"的模型没有 bound 会
一直想下去、永远写不出回复（`internal/inference/zgcompute.go:57-85`）。

日常运行里有三个写入方、三种权限，互不等价：attestor 那条 owner 签名的 `POST /settings` 是持久
的（下次开机生效），容器上的 `POST /_seal/settings` 是 owner 的热路径（立即生效、不
持久），`POST $SEAL_SIGN_SOCK/settings` 是 agent 自己的杠杆（立即生效、永不持
久 —— §7）。第四个写入方只为 pin 落在退役链上 role 里的 agent 而存在（§6）：容器
自己用 agentSeal 签名的 `POST /settings/seed`，attestor 只在一条从未被配置过的行上接受它一次。完整表格、
消息格式和迁移路径见 [CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md)。

## 9. 状态汇报与心跳

sealed 在 Phase 4 起就持续向 attestor 上报 `/status`，attestor 那侧负责
落库 `last_heartbeat` 列 + 用心跳缺失检测做被动兜底（见 attestor
README 的 sweep 部分）。

### 三件东西一张图

| 角色 | 写还是读 `currentStatus` | 什么时候动 |
|---|---|---|
| **`currentStatus`**（`status.go`）| —— 共享状态本身 | 是 `runHeartbeat` + `handleDrift` 共享的**单点真源**：当前 severity（`running` / `warning` / `error`）+ message |
| **`handleDrift`**（`main.go`）| **写** | watcher 每 30s 一次 tick 跑 drift + uploader.Apply，按结果分类后写进 currentStatus；warning / error 状态转换时**还会立刻**自己 POST 一次 `/status`，不等心跳 |
| **`runHeartbeat`**（`main.go`）| **读** | 每 5 分钟一次 ticker，把当下的 currentStatus 复读一遍 POST 给 attestor —— 像心跳一样让 attestor 持续看到这条 deployment 是活的 + 当前在哪个 severity |

—— 一句话：**handleDrift 决定 "现在是什么状态"，runHeartbeat 负责 "定期告诉别人"**。两个不互相覆盖，因为它们读写的是同一个 `currentStatus`，谁动了对方下次也能看到。

attestor 那侧，worker sweep 会把 15 min 没有 `/status` 的 deployment 与它的
sandbox 对账（见 attestor README）：sandbox 处于 started 但 `/healthz` 也不可达，
就标为 `Failed` 并删除 sandbox，同时广播 `ContainerFailed` 事件。只有 provider
提供 attestor TLS 声明时上报才能到达，所以 provider 不提供声明期间、以及它恢复提供
后的 15 min 内，sweep 不会根据过期心跳采取行动。

### `handleDrift` 的三态 severity

`handleDrift` 是 watcher 每次 tick 检测到 drift 后的回调：调
`uploader.Apply` 把 drift 推上链，然后按 Apply 的返回结果写
`currentStatus`。它分类的是 **"提交 drift 上链这一步发生了什么"** ——
包括 agentSeal 钱包没 gas（gas 不足 → `chain.Update` tx 进不去 → Apply
失败），所以钱包余额这种事也归它管。

提交失败从不报 `error`：agent 本身在运行、能应答，只是最新的数据还没上链；报
`error` 会让 attestor 把它显示为离线（容器阶段失败），CLI 也就不让聊天。Apply 的结果：

| Apply 结果 | 状态 | 上报时机 | 失败计数 |
|---|---|---|---|
| **成功**（drift 上链了，或无 drift）| `running` | 状态变回时上报 | 清零；重试退避重新开始 |
| **失败，owner 能处理** —— 典型：agentSeal 钱包没 gas | `warning`，"agent data not committed to chain: …" | **立刻** | 计数 |
| **存储账户不收或不给数据** | `warning`，"storage refused: <原因>" | **立刻** | 计数 |
| **存储账户不收，这次改存了 v1**（还没有东西在 v2 上） | `warning`，"storage refused: <原因>" | **立刻** | 清零 |
| **attestor 让晚点再交**（`commit_running`、`commit_pace`） | 不变 | 不上报；到那时之前不再提交 | 不计数 |
| **失败，其他** —— 典型：0g-storage 上传超时、RPC 异常、indexer 不可达 | `warning`，"agent data not committed to chain (N attempts): …" | **连续 5 次**失败后，避免单次网络抖动显示出来 | 计数 |

`status.go::severityOf` 把 owner 能处理的原因（"insufficient funds"、seal 钱包自己
那笔交易不带数据的回滚）和其他原因分开；`commitretry.go::commitFailureStatus`
把两者都变成 warning。每次失败都会拿 seal 钱包核对（`fundsShortfall`）：余额不够
失败那一步按当前 gas 价格要付的 gas（存储上传在 0G Storage v1 下按 45 万、v2 下不算；
update 按 35 万，由 attestor 发时不算；取 Galileo 上测到的最大值再往上取整），就立刻按钱不够处理，warning 里写出钱包地址和两个金额
（"the agent's wallet 0x… has 0.10 OG, about 0.90 OG is needed for its next
transaction"）。这既覆盖错误里没说原因的失败，也替换掉 "insufficient funds" 错误自带
的金额——那是存储费（几个 wei），不是一次提交要花的钱。读不到余额时仍按错误本身分级。

重试会退避（`commitretry.go`）：同一份内容连续失败 n 次后，下次尝试等 30 秒·2^(n-1)，
最多 30 分钟；有新内容要提交时下一个 tick 就试，成功后重新开始。重试只上传失败的那次
还没传的部分（`internal/uploader/pending.go`）：后面的上传或 update 失败之前已经传上去
的 blob 会被复用，链上还没有的角色沿用当时生成的 data key，所以每个 blob 只付一次钱。
内容回到本次启动中较早一次提交时的样子（加了一条记忆又删掉、改动被撤回）时，提交引用
当时上传的 blob（同一个 data key，条目换了路径也一样，`internal/uploader/uploaded.go`），
只发 update。两者都只记在本次启动的内存里。

### `runHeartbeat` 的 5min ticker

`main.go` 在 Phase 4 之后起一个 goroutine：每 5 分钟一次
`currentStatus.Get()`，POST `/status`。上报失败只打日志，不影响进程 ——
attestor 那侧靠 15min 阈值兜底。

### serve-proof 的 `data_hash` 来源

serve-proof envelope 的 `data_hashes` 是一个 **`data_hash` root 的扁平列表**（TEE 当下
在跑的那些）。内部,`currentSnapshot` 里每个 role 记两字段：
- `content_hash` = sha256(本地 plaintext) —— 只用于 drift 检测,**不**进 envelope
- `data_hash` = 该加密包在 0g-storage 的哈希，即 v1 root 或 v2 data hash（链上引用的那个）—— 进 envelope 的
  `data_hashes` 的就是它

drift 检测只用 `content_hash`，但 serve-proof 要带 `data_hash` 给 verifier
做"链上引用 == 我现在跑的"的交叉校验。`data_hash` 的来源有两条路：

1. **本 sealed 实例自己上传过该 role 的加密包** —— `RecordChainUpload` 落
   `currentSnapshot[role].DataHash = 新上传的 root`
2. **本实例从没上传过、但本地 plaintext 跟链上一致** —— `state.go::UpdateCurrentSnapshot`
   兜底：若 `prev.DataHash == ""` 且 `contentHash == chainSnapshot.ContentHash`
   且 `chainSnapshot.DataHash != ""`，把 `chainSnapshot[role].DataHash` 抄进
   currentSnapshot。语义：本地 plaintext 跟链上一致 → 链上那个 storage root
   就是现在能背书的 data_hash

路径 2 覆盖本次启动从链上还原、之后没变过的每个 role —— 比如 agent 从没改过的
persona：本实例没有上传过它，但链上有。没有路径 2 的话 envelope 里那条 role 报不出
data_hash，verifier 会判 ✗。

监督器耗尽重启次数后，进程失败会固定为 error；上传成功或心跳不能清除它。只有显式重启实际恢复到 Running 后才解除该错误，避免把已死亡的框架重新标为在线。
