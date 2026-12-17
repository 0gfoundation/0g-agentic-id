# 运行代理 API

[English](./OPERATORS.md)

NFT owner 可以为已铸造的 agent 指定一个 operator，并授予它一组权限。operator
用自己的钱包创建、充值、acknowledge 和控制沙盒，并执行权限所列的 owner 操作。
授予全部权限时，operator 在链下能做 owner 对这个 agent 做的一切，唯独拿不走 owner
的凭据：可以让 agent 使用，但不能读取、修改或批准交出。NFT 所有权、克隆、授权本身、
owner 的通知地址和所有合约调用仍由 owner 掌握。不需要修改 sandbox 协议或合约。
参见 [SDK 使用流程](../sdk/typescript/OPERATORS.zh.md)。

## 权限

owner 在签名授权中逐项写明每个权限，没有通配符。权限名来自共享表
[`docs/delegation-permissions.json`](../docs/delegation-permissions.json)，attestor、sealed
和 SDK 各自的测试都以它为准。

| 权限 | attestor | sealed（见 [sealed/ARCHITECTURE.zh.md](../sealed/ARCHITECTURE.zh.md) §7） |
|---|---|---|
| `start` | `POST /start`（resume，以及创建首个沙盒） | — |
| `stop` | `POST /stop` | — |
| `recreate` | `POST /reset`；替换现有沙盒的 `/start` 或 `/retry` create；创建首个沙盒 | — |
| `retry` | `POST /retry` | — |
| `status` | `GET /deployments?operator=` | — |
| `session` | — | `0GSealAuth`（harness bearer）、`0GSealClaim`、`0GSealClear`、`0GSealCompact`、`0GSealRestart` |
| `logs` | — | `0GSealLog`、`0GSealSignatures` |
| `settings` | `GET` / `POST /settings` | `0GSealSettings` |
| `credentials` | `GET` / `POST /credentials` 和 `GET /credentials/pending`，限 operator 自己的凭据集 | `0GSealCredentials`、`0GSealCredAudit`、`0GSealCredBrowser`、`0GSealCredDisconnect`、`0GSealCredLogin`、`0GSealCredPending`、`0GSealCredDecide`，以及 EIP-712 `CredentialSet` 和 `Approval` 签名，限 operator 自己的条目 |
| `merge` | — | `0GSealMerge` |

`session` 把 owner 的 harness bearer 交给 operator，与 owner 拿到的是同一个
token：在 agent 内部，operator 在 harness 提供的每个路由上都以 owner 身份行事，
其中包括审批技能提案（含插件代码）和写入 agent 当作 owner 所写的记忆。

`credentials` 让 operator 给 agent 提供自己的密钥（网页登录除外，只属于 owner）：它签名的一份凭据集，与 owner 的
凭据集并列，只有它自己能改。它碰不到 owner 的凭据集：operator 不能读取、修改、批准交出
或引用 owner 的条目（`sealed/CREDENTIALS.zh.md`，持有人）。

不可委托：`PUT /operator`、`POST /clone`，以及所有 AgenticID 合约调用（包括转让）。
表外的名字无法签进授权。`GET` / `POST /credentials/notify` 只设置签名钱包自己的地址，
不能替别人签：operator 登记自己的地址后，与 owner 一样收到它能处理的提醒：授权列有
`credentials` 时，agent 的待处理凭据请求（数目是整个 agent 的，含 owner 的请求）；
它自己的凭据到期前一周；授权列有 `recreate` 时，要求迁移该 agent 的版本发布。

每处 owner 签名检查只做一个判断（`authorize_delegate`，
`crates/shared/src/auth/operator.rs`）：签名者是实时 NFT owner；或者签名者是当前
授权指定的 operator，授权列有该权限，且授权有效。有效的授权带有实时 owner
对其确切字节的签名，适用于本链、本合约和本 agent，版本与存储一致（被索引的
转让会使其失效），checkpoint 已受理且仍为 canonical，指定了 operator 且未过期。
operator 用自己的钱包签署与 owner 完全相同的内容：同样的
`X-Auth-Message` / `X-Auth-Signature` 消息、EIP-712 文档和 sandbox envelope。
operator 的 sandbox envelope 另外带有 [生命周期](#生命周期) 中所述的
`agentic_id` 绑定。

## 读取授权

`GET /operator?seal_id=0x...` 返回公开路由信息：`seal_id`、实时链上 `owner`、
`operator`（没有则为 null）、`version`、`expires_at`、`permissions`（实际生效的
权限列表，没有 operator 时为 `[]`）、`allow_recreate`（`permissions` 是否包含
`recreate`）、`grant`，以及 `checkpoint: null`。

`grant` 是 `operator` 背后的 owner 签名授权：
`{"version": <int>, "signed_message_b64": "<b64>", "signature": "0x<hex>"}`，与
`/provision` 交给容器的 `operator_grant` 是同一个对象。当前没有指定 operator 的
授权时（没有授权、已撤销、已过期或因转让失效）为 null。客户端应自行用链上
owner 校验 owner 对解码后确切字节的 EIP-191 签名，并从这些字节读取 operator
和权限，而不是信任摘要。
授权签署的是公开数据，通过 `PUT /operator` 重放会在版本和 `issued_at` 检查上失败。

GET 做与授权相同的授权检查，包括授权的 checkpoint 仍在 canonical 链上：未通过的
授权显示为没有 operator（`operator`、`grant` 为 null），读不到链时返回 503
`operator_checkpoint_unavailable`。它不获取新的链头或历史 owner。返回值不是授权
证明，运行请求受理和执行时会作权威校验。尚未 mint 时，它返回 deployment owner，operator 为
null，保留已有 owner 生命周期和 retry 请求。不返回凭据或容器证明材料。

仅指定 operator 需要 `GET /operator?seal_id=0x...&checkpoint=true`；它返回同样的摘要，
以及新的块末 `checkpoint: {number, hash}`。尚未 mint 时 checkpoint 仍为 null。
锚点取 latest 区块，不取可能早于一次所有权往返的旧 confirmed 区块。

## 写入授权

`PUT /operator` 接收 `{seal_id, signed_message_b64, signature}`。当前 NFT owner
用 EIP-191 对确切 JSON 字节签名。attestor 解析指令时拒绝未知字段。签名指令包含：

| 字段 | 含义 |
|---|---|
| `domain` | `AgenticID.Operator.v2`（或 `AgenticID.Operator.v1`，见下文） |
| `chain_id`、`contract`、`seal_id` | 授权适用的环境和 agent |
| `owner` | 当前链上 NFT owner |
| `base_version` | GET 返回的版本，写入采用 compare-and-swap |
| `operator` | operator 钱包；null 表示撤销。不能是 agent 自己的 agentSeal 地址（HTTP 400；已存的这类授权也不生效） |
| `permissions` | 授予的权限名，各写一次；有 operator 时至少一项，operator 为 null 时为 `[]` |
| `expires_at` | Unix 秒，0 表示不限期。到期后 operator 签的任何东西都不再被接受，sealed 卸下它的凭据集；它在当前这次启动里已经拿到的东西（harness bearer、它批准过的交出）在这次启动结束前仍然有效。要立即切断就撤销：每次写授权都会让当前启动退役 |
| `issued_at` | 写入前后五分钟内的 Unix 秒 |
| `checkpoint` | 指定 operator 时为带 `checkpoint=true` 的 GET 返回的非 null `{number, hash}`；撤销时为 null |

指定示例：
`{"domain":"AgenticID.Operator.v2","chain_id":16602,"contract":"0x…","seal_id":"0x…","owner":"0x…","base_version":3,"operator":"0x…","permissions":["start","stop","session"],"expires_at":0,"issued_at":1765000000,"checkpoint":{"number":123,"hash":"0x…"}}`。
撤销签署 `"operator":null`、`"permissions":[]` 和 `"checkpoint":null`。

`AgenticID.Operator.v1` 指令用 `allow_recreate`（布尔）代替 `permissions`，读作
`["start","stop"]`，`allow_recreate` 为 true 时再加 `"recreate"`。已存储的 v1
授权保持这一含义。

以下情况返回 HTTP 400，且不存储任何内容：未知的权限名（包括 `all`、`*`、
`transfer`、`clone` 或 `operator`）、同一权限名出现两次、有 operator 却为空列表、
operator 为 null 却列有权限、v2 指令带 `allow_recreate`、v1 指令带 `permissions`、
v2 指令缺少 `permissions`，或 v1 指令缺少 `allow_recreate`。

PUT（包括撤销）只接受已 mint 的 agent。每次变更都由 owner 在五分钟的 `issued_at`
窗口内签署新的限定范围指令。指定 operator 时，签名覆盖 GET 返回的原始锚点 `H`。
attestor 检查其 canonical hash、新快照 `T` 的 owner，以及该 NFT 在 `(H, T]` 中
没有 Transfer，校验跨度最多为 10,000 个区块。它不查询 `H` 的历史状态，
所以状态剪枝不会缩短签名窗口，也不需要 archive RPC。

撤销读取普通路由信息并签署 `checkpoint: null`；非空 checkpoint 返回 HTTP 400。
它跳过新锚点和 Transfer 日志校验，
仍保留 scope、当前 owner、签名新鲜度及基础版本检查。普通版本冲突返回 HTTP 409；
锚点被取代也返回 409，但带有 `error.code: 'operator_checkpoint_superseded'`
和可选的 `minimum_block`，需要刷新后明确重新签名，不能自动重试或重新签署。
每次成功写入（包括续期、修改权限或撤销）都会退役当前运行实例并清除沙盒映射；
更新后需要由相应控制钱包重新创建实例。owner 的设置和凭据集保留。
因此一个授权在一次 boot 的整个生命周期内保持不变。

PUT 验证所有权连续性后，记录与确切 proof、signature 和授权版本绑定的 checkpoint
准入事实。后续执行只检查该记录、一次 canonical header 查询和实时 owner，
不再查询历史状态。准入事实是存储记录，不是新的密码学证明。
header 不可用或 RPC 落后返回 HTTP 503；hash 不符则拒绝授权。客户端不能因 503
退回缓存权限或 owner 身份，也不能自动重试并重新签署授权写入。

## 生命周期

operator 用自己的钱包签署 create/start/stop envelope，并在签名对象顶层包含
`agentic_id`：`chain_id`、`contract`、`seal_id`、`operator_version`。
该对象参与签名，但不放进 provider 的创建 payload。operator 的创建请求只能使用
agent 配置的 sealed 镜像及兼容的推理凭据字段。

| 操作 | 权限 |
|---|---|
| resume（`/start` 带 `start` envelope） | `start` |
| 停止 | `stop` |
| 创建首个沙盒（没有沙盒记录时的 `/start` 或 `/retry`） | `start` 或 `recreate` |
| `/reset`，不论有没有沙盒记录 | `recreate` |
| 替换现有沙盒（`/start` create、`/retry`） | `recreate` |
| `/retry` | `retry`；重试会创建沙盒时，另需该创建对应的权限 |

容器阶段为 failed 或 stopped，或为 not started 且没有沙盒记录时，重试会创建沙盒
（`retry_creates_sandbox`）；worker 使用同一判断。operator 的重试 envelope 是
operator create envelope，与 `/reset` 相同。worker 按 envelope 绑定的授权版本
重新检查该创建。

受理请求和执行任务时都会检查授权。启动记录分别保存 NFT owner、operator 和
授权版本。`/provision` 保留 v3 provider 证书、provider instance、固定容器公钥及
boot proof 校验；状态回报和容器凭据写回也会检查委托是否仍有效。
agent 密钥不会交给 operator 钱包。

## 设置、凭据和列表

- `GET` / `POST /settings` 接受持有 `settings` 的 operator，设置消息格式不变。
- `GET` / `POST /credentials` 接受持有 `credentials` 的 operator，限它自己的凭据集：
  凭据集按持有人（owner、operator）分开存储，写入的 `CredentialSet` 必须由请求的
  签名者签名，读取返回签名者自己的凭据集。owner 读取时还会列出 operator 的凭据集
  （`others`）。
- operator 签名的 `GET /credentials/pending`（`AgenticID.CredentialsPending.v1:<operator>:<ts>`）
  除自己拥有的 agent 外，还返回当前授权以 `credentials` 指定它的每个 agent 的计数。
- `GET /deployments?operator=<addr>` 带 `<addr>` 签名的
  `X-Auth-Message: 0GDeployments:<addr>:<ts>`（与 `?owner=` 相同的格式和 300 秒窗口），
  返回当前授权以 `status` 指定 `<addr>` 的每个 agent 的 owner 视图行，每个授权都按该
  agent 的实时 owner 校验。同时传 `owner` 和 `operator` 返回 HTTP 400。这个列表和
  operator 的待办计数最多检查 256 个授权，每次 8 个；检查失败的行被略过，只有一行都
  列不出、且有检查因链或数据库失败时，才返回 503。

operator 的凭据集只在当前授权以 `credentials` 指定该 operator 时有效：只有这时
`/provision` 才把它交给 boot（`others`），owner 读取时才列出它；之前 operator 的凭据集
保留但不下发。转让会删除所有持有人的凭据集。

## Provision

当前有效的授权指定了 operator 时，`/provision` 的回复在顶层带有不加密的
`operator_grant: {"version", "signed_message_b64", "signature"}`，owner 启动和
operator 启动都一样；否则省略该字段。容器自行用实时 owner 校验 owner 签名，
在本次 boot 的整个生命周期内保留该授权，并据此处理 operator 的 owner 签名请求。
校验授权时链不可用返回 HTTP 503，sealed 会重试。

## 清理与限制

授权变更与旧 boot 退役在同一个数据库事务内完成。旧沙盒 ID 写入持久清理队列，
包括撤销后才返回的在途创建结果。worker 每 60 秒重试一次；attestor 需要现有的
provider 管理权限来删除旧沙盒，失败项保留等待重试。清理只作用于捕获的旧 ID，
不会删除替换后的实例。
已受理的 create 完成时会重新检查 owner、授权和 boot generation；
不会仅因原始请求 envelope 已过期就丢弃创建结果。
依赖故障会触发有限次重试，并持久保留已创建的沙盒供后续重新校验；只有明确的权限
或 boot generation 拒绝才会将该结果交给清理流程。
授权本身的有效期仍会阻止绑定到期后才完成的 create；worker 不会为了完成操作而延长
owner 授予的权限。
如果数据库在有限次重试后仍无法保存已受理的创建结果，worker 会保留沙盒并报告其 ID，
要求 attestor 管理员介入。自动恢复需要该创建结果已持久保存。

实时 owner 检查会立即拒绝其他 owner 的授权。签名 checkpoint 把授权锚定到
一个所有权 epoch：对于锚定在区块 `H` 结束时的新授权，迟到的 `H` 或更早区块中的
Transfer 事件不会撤销它；`H` 之后的所有权转移在被 indexer 索引后使它失效。
A → B → A 往返后的撤权依赖 indexer 追上进度，实时 owner 检查本身无法识别这种往返。

有效期限制后续 operator 请求及 provision/status/writeback 权限续用，不是自动
停机时间。撤销不能抹除已经交给运行容器的 agent 密钥，仍需实际清理旧实例。
已经发给 provider 或已受理的写回可能完成。本功能不包含空闲调度、请求唤醒，
也不改变现有停止与状态持久化语义。

## 委托记录

一套授权同时扩展操作者机制：属主签署一条委托记录（见
[docs/delegations.md](../docs/delegations.md)），记录中指定的持有者签署请求。
持有者把记录与属主的 EIP-712 签名放进 `X-Delegation-Record` /
`X-Delegation-Signature` 头，与自己签署的常规 owner-auth 签名一并呈交；
不带记录头的请求行为与 0.6.3 完全一致（由已存储的授权裁决）。

- `kind: session`——属主自己的浏览器密钥。它在 `GET`/`POST /settings`、
  `GET`/`POST /credentials`、`GET /credentials/pending`、
  `GET /deployments?owner=` 与恢复、停止两个生命周期信封上等同属主，
  走属主的启动围栏。
- `kind: operator`——另一方的钱包，行为如同 0.6.3 操作者，作用于头签名
  路由，按记录列出的权限。本版本中其生命周期信封路由仍只能通过
  0.6.3 授权：运行时启动围栏绑定授权版本。
- 已存储的 0.6.3 授权经转换器读取为 `kind: operator` 记录，并由同一个
  `check_delegation_rules` 裁决，授权行为没有任何改变。

资金与所有权从不让渡：`POST /deploy`、`POST /clone`、`PUT /operator`、
`GET`/`POST /credentials/notify` 以及所有合约调用忽略记录头。

attestor 记住它接受的每个记录，并提供一组 `/delegations` 端点：
`GET /delegations?owner=`（按状态列表）、`POST /delegations/revoke`
（单个 id；属主或记录自身的持有者）、`POST /delegations/revoke-sessions`
（属主签名：调用时刻之前签发的一切 `session` 记录都被拒绝，无论是否见过）、
`GET /delegations/revoked`（撤销的 id 与 session 截断点，供 agent 心跳拉取）。
撤销与截断点与其余 attestor 状态一样在重启后仍然生效。旁边是 sandbox
provider 授权这一组：`GET /sandbox-grant?owner=`（grantee 与属主当前授权）、
`POST /sandbox-grant`（转发属主签名的授权 envelope）、
`DELETE /sandbox-grant`（转发属主签名的撤销），console 的 session 因此能以
attestor 的 app 身份（`GET /config` 的 `sandbox_grantee`）启停属主的 agent。

`ATTESTOR_CONSOLE_ORIGINS` 设置 console 来源的 CORS 允许清单
（默认空 = 与从前一样没有 CORS 头；永不允许凭据，不从 Cookie 读取），
`GET /config` 以 `console_origins` 公布它。
