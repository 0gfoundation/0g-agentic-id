# 属主授权：记录与校验

[English](./delegations.md)

一套授权同时覆盖浏览器登录与运行时操作者。属主签署一条委托记录；记录中指定的
持有者签署请求；一个校验函数回答"允许"或带名字的拒绝。本文件描述记录格式与
三端（attestor Rust、sealed Go、SDK TypeScript）共享的校验库；0.6.3 之后的
后续 PR 再接入传输与服务（路由、撤销、浏览器流程不在本文件）。

## 记录

EIP-712 typed data，域名 `AgenticID.Delegation`，版本 `1`，chainId 与
verifyingContract 为所在环境的 AgenticID 合约。钱包可以按结构化方式展示：

```
Delegation(address owner, address holder, string kind, bytes32[] agents,
           string[] permissions, uint64 expiresAt, uint64 issuedAt, bytes32 id)
```

| 字段 | 含义 |
|---|---|
| `owner` | 签署者；要接受该记录，`owner` 在校验时必须是目标 agent 的链上现任属主 |
| `holder` | 在该记录下签署请求的地址（绝不能是某个 agentSeal 地址） |
| `kind` | `session` 或 `operator` |
| `agents` | 记录覆盖的 seal id；为空 = 校验时 `owner` 名下的全部 agent（仅限 `session`） |
| `permissions` | [`delegation-permissions.json`](./delegation-permissions.json) 中的名字 |
| `expires_at` | Unix 秒；`session` 最多 `issued_at` + 7 天；`operator` 0 = 无期限 |
| `issued_at` | Unix 秒 |
| `id` | 创建方选择的 32 随机字节；撤销按名字引用它 |

`session` 类型是属主自己的浏览器密钥：以属主身份行事，权限固定为共享表
`delegations.session_preset` 的一组（`status`、`session`、`logs`、`settings`、
`credentials`、`merge`、`start`、`stop`）。`operator` 类型是平台或其他人的密钥，
在列出的 agent 上代表属主行事，权限只能取自 `delegations.operator_allowed`（`start`、
`stop`、`status`、`session`、`logs`、`settings`、`merge`）：operator 记录永远不含
`credentials`。

资金与所有权不委托：所有 AgenticID 合约调用（含转账）、`POST /clone`、授权写入与
通知地址，始终只认属主自己的签名。

## 校验

三种语言各有一个纯函数（attestor 的 `check_delegation`、sealed 的 `Check`、SDK 的
`checkDelegation`）：函数内部不访问网络与链，现任属主由调用方传入，撤销是查询。
输入：记录、其 65 字节签名、请求签署者、目标 agent 的 seal id 与 agentSeal 地址、
现任属主、`owner_since`（现任属主得到该 agent 的 Unix 时间；从未转让为 0）、动作的
权限名、当前时间、EIP-712 域，以及撤销 id 查询。当以下规则全部成立时，
`holder` 签署的请求被允许：

1. 记录格式合法；
1. EIP-712 签名恢复出 `owner`；
1. `holder` 不是该 agent 的 agentSeal 地址；
1. `kind` 是 `session` 或 `operator`；
1. `operator` 的 `agents` 非空；
1. `agents` 非空时目标 agent 在其中；
1. 所有权限名（记录中的与请求的）都在共享表中；
1. `session` 记录只列 session 预设内的权限（子集可以）；
1. `operator` 记录只列 `operator_allowed` 内的权限；
1. `session` 记录在签发后 7 天内到期，且必须有到期时间；
1. `issued_at` 最多比 `now` 早 300 秒（容忍时钟偏差），两种类型都查；
1. `owner` 是传入的现任属主；
1. `issued_at` 不早于 `owner_since`（agent 上次易手之前签的记录不再生效）；
1. 请求签署者是 `holder`；
1. `now < expires_at`（0 = 无期限，仅限 `operator`）；
1. `id` 未被撤销；
1. 请求的权限在列表中。

第一条不成立的规则即为拒绝原因：`malformed_record`、`not_owner_signed`、
`holder_is_agent_seal`、`unknown_kind`、`empty_agents_operator`、
`agent_out_of_scope`、`unknown_permission`、`outside_session_preset`、
`outside_operator_set`、`session_expires_beyond_seven_days`、`issued_in_future`、
`owner_not_live_owner`、`issued_before_owner`、`signer_not_holder`、`expired`、
`revoked`、`missing_permission`。三种语言的校验按
同一顺序实现。

校验分两半实现。一半验签名（`malformed_record`、`not_owner_signed`：attestor 与
SDK 的 `verify_delegation_signature`、sealed 的 `VerifySignature`）；另一半对签名
已验证的记录按同一顺序套用其余全部规则（`check_delegation_rules` /
`CheckRules`）。单次调用入口（`check_delegation`、`Check`、`checkDelegation`）按序
执行两半。签署的记录走两半；转换来的 0.6.3 授权先走 0.6.3 授权自身的验证，再直接
进入规则那一半，旧授权因此不需要新的委托签名。

## 测试向量

[`delegation-vectors.json`](./delegation-vectors.json) 保存固定签名的记录、请求与
上述每条规则的预期结果（含两种类型的允许用例），以及一份
`malformed_records` 列表（无 `0x` 的 agent id、无 `0x` 的 owner、未知字段、负的
`expires_at`、超出安全整数上界的时间戳），三端的解析器都必须拒绝。attestor、sealed 与 SDK 的测试都
加载它，三边的编码与校验因此不会漂移。签名的私钥不写入文件：每个密钥都是其角色
标签的 keccak256，签名可确定性重生成。

同一文件的 `wire` 一节固定 attestor 的授权端点：对 `GET /delegations`、属主签名
与持有者签名的 `POST /delegations/revoke`、`POST /delegations/revoke-all`、
`GET /delegations/revoked`，逐一给出确切的 `X-Auth-Message` 格式、请求体、
响应示例，以及用向量密钥签出的一个固定请求。attestor 的路由测试就发送这些
请求本身，因此 sealed 与 SDK 按示例对接；改了路由而不改这一节，attestor 的
测试会失败。

## 从 session 启动与停止

session 记录的启动与停止请求以 attestor 自身的 app 身份送达 sandbox
provider，持有者因此不需要属主的钱包。属主只需在 provider 处一次性授权：
把 `start` 与 `stop` 授予 `GET /config` 以 `sandbox_grantee` 公布的地址
（attestor 的 admin 签名者；未配置时为 `null`）。console 通过
`POST /sandbox-grant` 替属主完成这件事，转发属主签名的授权 envelope；
`GET /sandbox-grant?owner=` 查看当前授权，`DELETE /sandbox-grant` 以同样的
方式撤销。

有了授权，session 记录的 `POST /start` 与 `POST /stop` 即被接受，以
attestor 的身份执行，费用记在属主名下。没有授权时，它们在排队之前就以
409 `sandbox_grant_missing` 拒绝；若属主在 API 检查之后、worker 调用之前
撤销授权，启动会以停止告终、停止则保持 agent 原状态，各发出一条
`sandbox_grant_missing` 警告。属主签名与操作者授权的请求不受影响：与从前
一样转发各自的 envelope，从不查询这项授权。

## 读取 0.6.3 操作者授权

已存储的 `AgenticID.Operator.v2` 指令可读取为其唯一 agent 的 `kind: operator`
记录：owner 相同，holder 为操作者，`agents` 为指令的 seal id，权限名、
`expires_at`、`issued_at` 沿用指令，`id` = 指令精确字节的 keccak256。属主无需
重签任何东西；0.6.3 授权的写入与提供方式不变。授权先通过 0.6.3 自身的签名验证，
再由校验的规则那一半裁决请求（向量文件为这条路径固定了一例 `allow` 与一例
`missing_permission`）。

传输与服务如下。
超出 9007199254740991（2^53-1，JSON 安全整数上界）的时间戳列入
`malformed_records`：接近 i64::MAX 的 `issued_at` 曾在规则内让
`issued_at + 7 天` 溢出，因此任何解析器都不接受它，且各处的加法均改为
有检查的运算（共享表与向量文件中的 `record_timestamp_max`）。

## 传输与服务（attestor）

持有者按属主的方式签署请求本身——同样的 `X-Auth-Message` /
`X-Auth-Signature` 头或沙箱信封——并把记录一并呈交：
`X-Delegation-Record`（记录 JSON 的 base64）与 `X-Delegation-Signature`
（0x 十六进制，属主对记录的 EIP-712 签名）。属主签名的请求不变；不带记录
头的请求行为与 0.6.3 完全一致（由已存储的授权裁决）。

| attestor 路由 | 权限 | owner | session | operator（记录） | operator（0.6.3 授权） |
|---|---|---|---|---|---|
| `GET` / `POST /settings` | `settings` | 可 | 可 | 可 | 可 |
| `GET` / `POST /credentials` | `credentials` | 可 | 可 | 可 | 可 |
| `GET /credentials/pending` | `credentials` | 可 | 可 | 可 | 可 |
| `GET /deployments?owner=` | `status` | 可 | 可 | 可 | — |
| `POST /start`（`action=start`，恢复） | `start` | 可 | 可 | 不可 | 可 |
| `POST /stop` | `stop` | 可 | 可 | 不可 | 可 |
| `POST /start`（`action=create`）、`POST /reset`、`POST /retry` | `recreate`/`retry` | 可 | 不可 | 不可 | 可 |
| `GET /delegations`（列表）、`POST /delegations/revoke-all` | `status` | 可 | 可 | 不可 | 不可 |
| `POST /delegations/revoke` | — | 可 | 自己的记录 | 自己的记录 | — |
| `GET /delegations/revoked` | 无（公开的 id 与截断点） | 可 | 可 | 可 | — |

资金与所有权从不接受记录：`POST /deploy`、`POST /clone`、`PUT /operator`、
`GET`/`POST /credentials/notify` 以及所有 AgenticID 合约调用都忽略委托头。
`session` 记录的持有者等同属主，走属主的启动围栏；本版本不接收
`operator` 类型记录走生命周期信封路由（运行时启动围栏绑定 0.6.3 授权版本），
因此开通算力仍需属主亲签或 0.6.3 授权。

attestor 记住它接受的每个记录（owner、holder、kind、agents、permissions、
`issued_at`、`expires_at`、`id`、首见与末见时间、其签名），撤销状态与其余
attestor 状态一样存在自己的表里。`GET /delegations?owner=0x…`
列出它们及状态（`active`、`expired`、`revoked`），属主签名或由记录含
`status` 的持有者签名。`POST /delegations/revoke` 撤销一个 id：属主签名，
或由该记录自身的持有者签名（持有者可撤销自己；撤销他人记录需属主）。
`POST /delegations/revoke-all` 仅属主签名，拒绝该属主在调用时刻之前签发
的一切 `session` 记录，无论 attestor 是否见过；其时间戳必须严格晚于该属主上一次
被接受的 `revoke-all` 请求的时间戳（同样跨重启保存），截获的请求因此无法
重放来再次登出属主。`GET /delegations/revoked?owner=&since=`
返回撤销的 id、session 截断点和 `as_of`（attestor 读取它们时的时钟），供心跳拉取；
下一次拉取从 `as_of` 减 60 秒开始，答复在路上时写入的撤销不会漏掉。撤销与截断点在
重启后仍然生效。

消息为 EIP-191，300 秒窗口，标签后依次是链与 AgenticID 合约：
`0GDelegations:<chainId>:<contract>:<owner>:<ts>`（列表）、
`0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<ts>`（撤销）、
`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<ts>`（按类撤销，
发往 `POST /delegations/revoke-all`，体为 `{"owner","kind"}`，`kind` 为 `session`
或 `operator`）。`<chainId>` 为十进制，`<contract>` 为小写 `0x`。

## 浏览器来源（CORS）

`ATTESTOR_CONSOLE_ORIGINS` 列出 attestor 允许跨域应答的 console 来源
（逗号分隔，默认空 = 与从前一样没有 CORS 头）。被允许的来源获得仅含该来源的
`Access-Control-Allow-Origin`，方法 `GET`、`POST`、`PUT`、`DELETE`，以及 SDK
发送的头（`X-Auth-Message`、`X-Auth-Signature`、`X-Delegation-Record`、
`X-Delegation-Signature`、`X-Agentic-Client`、`Content-Type`），并对上述路由的
预检作出应答。永不允许 Credentials，
不从 Cookie 读取任何东西。`GET /config` 以 `console_origins` 公布该列表，
供 sealed 采用同一允许清单（PR 3）。

## 浏览器登录与传输（SDK 侧，设计的第 4 个 PR）

SDK 交付浏览器这一半。用 `createSessionLogin`
（`@0gfoundation/0g-agentdna/browser`）建立登录：在浏览器里生成 holder
密钥，构造 `session` 记录（属主拥有的全部 agent、固定的 session 预设、
最多 7 天的有效期、随机的 `id`），请钱包对它做一次 EIP-712 签名（EIP-1193
的 `eth_signTypedData_v4`，或 viem 钱包客户端），返回记录、签名和 holder
账户。超过 7 天的时长或预设之外的权限在请求钱包之前即被拒绝。控制台把
`{record, signature, holderKey}` 存进 `LoginStore`（localStorage 或内存）；
holder 密钥永不离开浏览器。

此后 `new AgentDNA({ ..., delegation: { record, signature, holderKey } })`
按今天属主请求的完全相同方式签署每个日常请求——同样的
`X-Auth-Message` / `X-Auth-Signature` 头，生命周期路由同样用沙箱信封——
但签名者是 holder，且每个请求多带两个头：`X-Delegation-Record`（记录 JSON
wire 形式的 base64）与 `X-Delegation-Signature`（属主对它的 65 字节
EIP-712 签名）。状态、对话、任务、文件、审批、设置、启动与停止都经登录
完成；“我的 agent” 列出的是记录的 owner。资金与所有权不经记录：链上调用、
deploy/clone、操作者授权写入与 provider 注册表仍请求钱包（仅持有登录时
这些调用直接拒绝）。

浏览器登录是放在 console 源的存储里的一把密钥。任何在该源上运行的
脚本——console 自己的打包代码、被注入的依赖、任何在该源获得脚本执行权的
东西——都能从 localStorage 读到它，并在登录过期或被撤销之前一直使用。
7 天的有效期上限与退出登录（本设备 `revoke`、全部 `revoke-all`）
就是损害的上界。因此 console 必须自身提供严格的
`Content-Security-Policy`，登录也永不用于资金与所有权——这两类调用始终
请求钱包。

SDK 调用的 attestor 路由（attestor 侧是 PR 2）：

- `GET /delegations?owner=<address>`——attestor 见过的记录，每行是记录
  自身的字段（owner、holder、kind、agents、permissions、`issued_at`、
  `expires_at`、`id`）加上 `state`（`active`、`expired`、`revoked`）、
  `revoked_at`、`first_seen` 与 `last_seen`；与其他属主请求同样方式签名
  （`0GDelegations:<chainId>:<contract>:<owner>:<unix>`），登录时由 holder 签。
- `POST /delegations/revoke`——`{"owner": …, "id": …}`；消息为
  `0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<unix>`，属主签名，或由该记录自身的
  持有者签名并附上记录两个头——即便此时 `<owner>` 也是记录的 owner，
  永不是签名者地址。
- `POST /delegations/revoke-all`——`{"owner": …, "kind": …}`（session 或
  operator），属主签名
  （`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<unix>`）；此刻之前
  发行的该类每条记录都被拒绝。
- `GET /delegations/revoked?owner=<address>&since=<unix>` 与
  `GET /config` 里的 `console_origins` 属于 attestor 侧。

SDK 也会读取 `GET /delegations/revoked?owner=&since=`——答案在 `session_cutoff`
之外还带 `operator_cutoff`，带 `seal=` 时带上该 seal 的 `owner_since`——
（`ag.delegations.revoked(since, sealId)`）；`GET /config` 中的 `console_origins`
已暴露在 SDK 的配置类型里。

本设备退出 = 登录以 holder 签名撤销自己的记录，然后忘掉密钥；全部退出 =
钱包签名的 `revoke-all`（本设备密钥随之一并忘掉）。`ag.delegations`
提供 `list`、`revoke`、`revokeAll({ kind })`。