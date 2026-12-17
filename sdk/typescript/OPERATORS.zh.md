# 运行代理方

[English](./OPERATORS.md)

NFT owner 可以为一个 agent 指定一个 operator，由它提供沙盒并支付费用，并按 owner
授予的权限代为操作这个 agent。operator 使用自己的钱包创建沙盒、向自己的 provider
余额充值、acknowledge provider，签名的内容与 owner 完全相同：同样的沙盒 envelope、
`X-Auth-Message` 头和 EIP-712 文档。owner 签一次授权，就可以让 operator 在任务到来时
唤醒 agent、推进任务、完成后停掉沙盒，此后无需 owner 再签名。授予全部权限时，
operator 在链下能做 owner 对这个 agent 做的一切，唯独拿不走 owner 的凭据：可以让
agent 使用，但不能读取、修改或批准交出。NFT、克隆、operator 授权本身、owner 的通知
地址以及所有合约调用仍归 owner。这不需要修改 sandbox 协议，也不授予 NFT approval
或全局管理员权限。

## 权限

owner 签署一份明确的权限列表。每个名称开放下表中的路由；共享表
[`docs/delegation-permissions.json`](../../docs/delegation-permissions.json) 是 attestor、
sealed 和本 SDK 各自测试所依据的来源。

| 权限 | Attestor | Agent 容器（`/_seal/*` 标签或签名文档） |
|---|---|---|
| `start` | `POST /start`（恢复，以及首次 provision） | |
| `stop` | `POST /stop` | |
| `recreate` | `POST /reset`；会重建已有沙盒的 `/retry` | |
| `retry` | `POST /retry` | |
| `status` | `GET /deployments?operator=` | |
| `session` | | `0GSealAuth`（用于对话、任务和会话的 harness token）、`0GSealClaim`、`0GSealClear`、`0GSealCompact`、`0GSealRestart` |
| `logs` | | `0GSealLog`、`0GSealSignatures` |
| `settings` | `GET` / `POST /settings` | `0GSealSettings` |
| `credentials` | `GET` / `POST /credentials`、`GET /credentials/pending`，限它自己的 set | `CredentialSet`、`Approval`、`0GSealCredentials`、`0GSealCredAudit`、`0GSealCredBrowser`、`0GSealCredDisconnect`、`0GSealCredLogin`、`0GSealCredPending`、`0GSealCredDecide`，限它自己的条目 |
| `merge` | | `0GSealMerge` |

`session` 把 owner 的 harness token 交给 operator，与 owner 拿到的是同一个：
在 agent 内部，operator 以 owner 身份行事，包括审批技能提案（含插件代码）和写入
agent 当作 owner 所写的记忆。

`credentials` 让 operator 给 agent 提供自己的密钥（网页登录除外，只属于 owner）：它签名的一份 credential set，与
owner 的并列，只有它自己能改。operator 读不到、改不了、不能批准交出、也不能引用
owner 的条目（见 [Credential set 与值](#credential-set-与值)）。

不可委托：`PUT /operator`、`POST /clone`，以及所有 AgenticID 合约调用（包括转移）。
它们不在列表中，任何授权都无法包含。`credentials.setNotifyAddress` 设置签名钱包自己的
地址：operator 登记自己的地址后，与 owner 一样收到它能处理的提醒：授权列有
`credentials` 时，agent 的待处理凭据请求（数目是整个 agent 的，含 owner 的请求）；
它自己的凭据到期前一周；授权列有 `recreate` 时，要求迁移该 agent 的版本发布。

SDK 以 `OPERATOR_PERMISSIONS` 导出这些名称。签名的是逐项写出、按表中顺序排列的列表，
没有通配符。未知名称、重复名称或空列表在
签名前即被拒绝，attestor 也会以 HTTP 400 拒绝。不传 `permissions` 时，授权列出
`start` 和 `stop`，`allowRecreate: true` 时再加上 `recreate`。

## Owner 配置与 operator 托管

```ts
import { AgentDNA } from '@0gfoundation/0g-agentdna';
import { parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

const owner = await AgentDNA.fromAttestor(attestorUrl, { account: ownerKey });
const operatorAccount = privateKeyToAccount(operatorKey);
const operator = await AgentDNA.fromAttestor(attestorUrl, { account: operatorAccount });

const ownerAck = await owner.ack();
if (ownerAck) await owner.waitForTransaction(ownerAck);
const { sealId, agentId } = await owner.agent.deploy(
  { name: 'Sage', description: 'a hosted agent' }, { wait: 'minted' },
);

// 模型和密钥由 owner 配置（也可以授予 `settings`；有 `credentials` 时 operator 可以自带密钥）。
const { version } = await owner.agent.getSettings(sealId);
await owner.agent.setSettings(sealId, { provider: '0g-compute', model: modelName }, { baseVersion: version });
await owner.credentials.setModelKey(sealId, '0g-compute', inferenceKey, { push: false });
await owner.agent.setOperator(sealId, operatorAccount.address, {
  permissions: ['start', 'stop', 'recreate', 'retry', 'status', 'session'],
});

// operator 使用自己的 acknowledgement 和预充值余额提供计算资源。
const operatorAck = await operator.ack();
if (operatorAck) await operator.waitForTransaction(operatorAck);
await operator.waitForTransaction(await operator.deposit({ amountWei: parseEther('0.5') }));
await operator.credentials.setNotifyAddress('ops@example.org'); // 收到它能处理的提醒
await operator.agent.start(sealId); // 首次 provision，使用 owner 存储的 settings 和 credentials
const agent = await operator.agent.client(agentId); // `session`：operator 签 /_seal/auth，拿到 agent 的 owner token
await agent.chat?.([{ role: 'user', content: 'the task' }]);
await operator.agent.stop(sealId);
await operator.agent.start(sealId); // 恢复当前沙盒
```

基于 operator 钱包的 `AgentDNA` 可以直接调用授权允许的 owner 方法，无需其他改动：
`start`、`stop`、`reset` 和 `retry`；`getSettings` / `setSettings` 和
`pushSettingsToContainer`；作用于它自己 set 的 `credentials` API，包括 `approveOnce`、
`deny` 和 `pendingCounts`；以及 `client()` / `authenticate()`，和 agent 上的对话、任务、会话、
claim、clear、compact、restart、日志与 merge。`getOperator` 报告的授权缺少相应权限时，
SDK 会在签名前拒绝生命周期调用或 retry；其余调用照常签名发出，由 attestor 或 agent
决定。`listOperatedDeployments()` 签署 `0GDeployments:<operator>:<ts>`，以 owner 级
行返回当前授权以 `status` 指名该钱包的所有 agent，并拒绝缺少 owner 视图字段的行
（不支持 `?operator=` 的 attestor）。operator 签名的 `credentials.pendingCounts()`
还会统计授权以 `credentials` 指名它的 agent。

mint-only deploy 不要求 owner 钱包持有沙盒预充值余额。
一次性 `deploy({ ..., sandbox })` 保持原有的 owner 付费行为；
operator 托管流程从 owner 已铸造的身份开始。

`start(sealId)` 会查询当前 sandbox ID。只要映射存在，就尝试恢复，即使实例未就绪
或显示 offline；遇到 `NOT_RESUMABLE` 会报错，不会隐式 reset 或再创建一个付费沙盒。
只有映射为空时才选择首次 provision。`start(sealId, sandboxId)` 仍可以显式指定沙盒，
`stop(sealId)` 也可以自动查询 ID。

operator 的 start/reset/retry 可以传入 `sealedImage`、`framework` 等计算环境选项，
并遵守 attestor 的检查。以 `apiKey` 或 `sealedModelKey` 传入的模型密钥会存入 operator
自己的 credential set，这需要 `credentials`；没有该权限时，调用在签名前即被拒绝。只随
请求发送的密钥（`keepStoredModelKey`）不写入 set。operator 只有持有 `settings` 时，才会
补写 start 或 reset 原本要写的默认 settings。operator 看不到 owner 的 set，所以不带自己
密钥的 create 不会在客户端因缺少密钥被拒绝，由 attestor 和 agent 决定。

## Credential set 与值

credential set 按持有人分开（[`sealed/CREDENTIALS.zh.md`](../../sealed/CREDENTIALS.zh.md)，
持有人）：owner 的一份，以及授权列出 `credentials` 时 operator 自己的一份。每个钱包
只读写自己的 set。`get` 只在已存的 set 由本钱包签名时接受它，owner 和 operator 都一样；
否则抛出 `CredentialsUnverifiedError`，什么也不写。每个值都以本钱包地址作为持有人封装
（明文中的 `owner`），agent 只在值所属持有人的 set 里打开它，所以一方的密文放进另一方的
set 里无效。在别处封装的模型密钥（`credentials.sealModelKey`、`sealApiKey`）使用它所属
的持有人（`holder`，默认 owner）。防回滚记录按 agent 和持有人分别保存
（`credentialMarks`）。网页登录只属于 owner：operator 写入时，新增或修改的网页登录在
写入前即被拒绝，set 里已有的会被去掉，并在 `notice` 里说明。

对 owner，`get` 还返回 `others`：当前授权以 `credentials` 指名 operator 时它的 set，
只读。签名能恢复出其持有人、且定义和值都与 hash 一致时标为 `verified`，否则带 `why`。
owner 的 set 里有同名条目时，agent 用 owner 的。CLI 的 `cred ls` 把它显示为
"held by 0x…" 一节。

## 授权范围与更新

`getOperator(sealId)` 返回公开路由信息：`owner`、`operator`、`version`、
`permissions`（生效的列表；没有 operator 时为 `[]`）、`allowRecreate`（列表是否包含
`recreate`）、`expiresAt`、`grant`，以及通常为 `null` 的 `checkpoint`。attestor 不支持
权限列表时，`permissions` 由 `allow_recreate` 推出；本 SDK 不认识的名称会被略去。
attestor 对普通查询也做授权检查（checkpoint 已不在 canonical 链上的授权显示为没有 operator），但不获取新的区块锚点或历史 owner；返回值不是请求能够通过授权的证明，API、
worker 和 agent 会独立校验权限。尚未 mint 时，它返回 deployment owner，operator 为
`null`；已有 owner stop/reset/retry 流程仍然可用，但写入 operator 授权必须等 agent
mint 完成。

```ts
const grant = await owner.agent.getOperator(sealId);
await owner.agent.setOperator(sealId, operatorAccount.address, {
  baseVersion: grant.version, // 可选；省略时先读取当前版本再签名
  expiresAt: Math.floor(Date.now() / 1000) + 86400, // 省略或 0：直到更换或撤销
  permissions: ['start', 'stop', 'recreate', 'session', 'logs'],
});
await operator.agent.start(sealId); // 更新授权会使原运行实例退役
await operator.agent.reset(sealId); // 替换已有运行环境需要 recreate
await owner.agent.revokeOperator(sealId);
```

`setOperator` 签署 `AgenticID.Operator.v2` 指令，即以 EIP-191 签署的原始 JSON 字节，
字段顺序为：`domain`、`chain_id`、`contract`、`seal_id`、`owner`、`base_version`、
`operator`、`permissions`、`expires_at`、`issued_at`、`checkpoint`。`revokeOperator`
签署 `operator: null`、`permissions: []` 和 `checkpoint: null`。attestor 和 agent 把
`AgenticID.Operator.v1` 授权（带 `allow_recreate`）读作 `start` 和 `stop`，
`allow_recreate` 为 true 时再加上 `recreate`。如果 attestor 的 `GET /operator` 没有
`permissions`，列表为 `start`/`stop` 或 `start`/`stop`/`recreate` 时 `setOperator`
签署 v1 授权（`revokeOperator` 签 v1 撤销），其他列表在签名前即被拒绝。

每次成功更新授权，包括续期、更换和撤销，都会使当前运行实例退役、清除 sandbox
映射，并通过持久化 outbox 安排清理旧沙盒。新 operator 不能接管旧 operator 的沙盒
或余额。更新后需要重新 provision。一次启动沿用启动时的授权：agent 按链上实时 owner
校验授权上的 owner 签名，启动期间不会刷新。operator 的 credential set 和它签的
approval 只在当前授权以 `credentials` 指名该 operator 时有效；授权被更换或撤销后，
operator 的密钥随它一起失效，owner 的保留。

写入会比较签名中的基础版本。并发修改会抛出 `OperatorConflictError`；所有权锚点
被取代则抛出 `OperatorCheckpointSupersededError`，其 `code` 为
`operator_checkpoint_superseded`，并可能包含 `minimumBlock`。需要刷新锚点并明确
批准新的 `setOperator()` 签名，SDK 不会自动重试或重新签名。
operator 的生命周期签名还绑定 agent、chain、合约和授权版本，旧排队
请求不会因同一钱包被重新授权而恢复有效。执行前会再次检查授权；已经发送给
provider 的操作仍可能完成。

仅 `setOperator` 会请求 `GET /operator?seal_id=...&checkpoint=true`，同时取得当前版本
和新的块末 checkpoint；owner 签名覆盖该区块高度和 hash。SDK 会拒绝不安全的
JavaScript 区块整数、格式不正确的 hash 和缺失 checkpoint，不会自行补造。写入成功后
重新查询普通路由信息：总计一次 anchor GET、一次 PUT、一次普通 GET；锚点不可用时
不会自动重试或重新签名。

`revokeOperator` 只查询普通路由信息以取得 owner 和基础版本，签署 `checkpoint: null`，
PUT 后再次读取普通路由信息。撤销不获取新锚点，也不依赖 Transfer 日志可用；
它仍要求当前 owner 的新鲜、限定范围签名，并匹配基础版本。
手工构造的撤销请求如果包含非空 checkpoint，会返回 HTTP 400。

指定 operator 时，attestor 检查新快照 `T` 的 owner，以及签名锚点 `H` 之后到 `T`
之间没有发生 Transfer。它读取 canonical header 和 Transfer 日志，不查询 `H` 的
历史状态，因此状态剪枝不会缩短五分钟的 `issued_at` 签名窗口。校验范围最多为
10,000 个区块；更旧的锚点或期间发生的 Transfer 要求明确刷新并重新签名。
授权写入和后续执行都不需要 archive RPC。attestor 会记录与签名 proof、signature
和授权版本绑定的准入事实；后续执行校验该记录、一次 canonical header 查询、
实时 owner 和当前授权。准入事实不是额外的密码学证明。

新锚点取 latest 区块，不取滞后的 confirmed 区块。header 缺失或 RPC 落后返回
HTTP 503；hash 不匹配则拒绝授权。
锚定在区块 `H` 结束时的授权，不会被迟到的 `H` 或更早区块中的 indexer 事件删除；
`H` 之后的所有权转移在被 indexer 索引后使它失效。转出后又转回同一钱包的撤权
依赖 indexer 追上进度，实时 owner 检查本身无法识别这种往返。

每次生命周期调用或 retry 只解析一次 operator 身份和 deployment，并在该次请求内复用
这些数据来选择沙盒、规划模型密钥操作。下一次调用会重新读取，不跨调用缓存授权；
API 和 worker 仍各自执行授权检查。

NFT 转移会使原 owner 的委托和启动授权失效。

## 容器证明与功能边界

operator 签署运行请求并支付沙盒费用，启动授权仍记录真正的 NFT owner。
`/provision` 保留 provider v3 certificate、已绑定容器身份与启动证明等检查，
operator 钱包签名不能替代这些证明。agent 密钥只加密给验证过的容器，owner 的
credentials 仍通过既有 provision 通道交付。

已受理的 create 完成时，worker 会重新检查 owner、授权和 boot generation；
不会仅因原始请求 envelope 已过期就丢弃创建结果。
依赖暂时不可用时，worker 会有限次重试，并持久保留已创建的沙盒供后续重新校验；
只有明确的权限或 boot generation 拒绝才会安排清理，不因依赖故障直接删除结果。
授权本身的 `expiresAt` 仍是权限边界：若在 create 期间到期，结果就不能绑定给 agent；
worker 不会为了完成操作而自动延长授权。

本功能增加委托授权，不增加空闲调度或常驻唤醒网关。stop 保持现有语义，
不增加停机前最终状态同步，也不保证没有任务正在运行。应用需要在请求停机前
自行作出这些判断。

如果数据库在有限次重试后仍无法保存已受理的创建结果，worker 会保留沙盒并报告其 ID，
要求 attestor 管理员介入。自动恢复需要该创建结果已持久保存。
