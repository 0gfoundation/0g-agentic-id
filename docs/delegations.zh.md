# 属主授权：记录与校验

[English](./delegations.md)

一套授权同时覆盖浏览器登录与运行时操作者。属主签署一条委托记录；记录中指定的
持有者签署请求；一个校验函数回答"允许"或带名字的拒绝。本文件描述记录格式、
三端（attestor Rust、sealed Go、SDK TypeScript）共享的校验库，以及接受记录的
attestor 路由。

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
| `holder` | 在该记录下签署请求的地址（绝不能是 agentSeal 地址，既不是目标 agent 的，也不是记录属主持有的任何 agent 的） |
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
1. `holder` 不是目标 agent 的 agentSeal 地址，at attestor 与注册处也不是记录属主持有的任何 agent 的 agentSeal 地址；
1. `kind` 是 `session` 或 `operator`；
1. `operator` 的 `agents` 非空；
1. `agents` 非空时目标 agent 在其中；
1. 所有权限名（记录中的与请求的）都在共享表中；
1. `session` 记录只列 session 预设内的权限（子集可以）；
1. `operator` 记录只列 `operator_allowed` 内的权限；
1. `session` 记录在签发后 7 天内到期，且必须有到期时间；
1. `issued_at` 最多比 `now` 晚 300 秒（容忍时钟偏差），两种类型都查；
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
`revoked`、`missing_permission`、`session_record_required`。三种语言的校验按
同一顺序实现。

校验分两半实现。一半验签名（`malformed_record`、`not_owner_signed`：attestor 与
SDK 的 `verify_delegation_signature`、sealed 的 `VerifySignature`）；另一半对签名
已验证的记录按同一顺序套用其余全部规则（`check_delegation_rules` /
`CheckRules`）。单次调用入口（`check_delegation`、`Check`、`checkDelegation`）按序
执行两半。签署的记录依次走两半。

## 测试向量

[`delegation-vectors.json`](./delegation-vectors.json) 保存固定签名的记录、请求与
上述每条规则的预期结果（含两种类型的允许用例）。文件的每一节、每个条目都在下面
点名并描述。

`cases` 一节固定规则校验：每个条目是一条固定记录、一个固定请求，以及它必须
给出的答复。

| 名称 | 答复 | 固定什么 |
|---|---|---|
| `allow_session_all_agents` | allow | `agents` 列表为空的 session 授权所有 agent |
| `allow_session_listed_agent` | allow | 只授权它列出的那一个 agent 的 session |
| `allow_operator_no_expiry` | allow | operator 记录不需要 `expires_at` |
| `wrong_signer_not_owner_signed` | `not_owner_signed` | 记录不是由其 owner 签署 |
| `owner_not_live_owner` | `owner_not_live_owner` | 记录的 owner 不是链上的现 owner |
| `agent_out_of_scope` | `agent_out_of_scope` | 请求的 agent 不在记录的列表里 |
| `empty_agents_operator` | `empty_agents_operator` | operator 记录必须至少列一个 agent |
| `missing_permission` | `missing_permission` | 请求的权限不在记录里 |
| `expired` | `expired` | `expires_at` 已经过去 |
| `revoked` | `revoked` | 记录出现在撤销列表里 |
| `session_beyond_seven_days` | `session_expires_beyond_seven_days` | session 不得超过七天 |
| `session_without_expiry` | `session_expires_beyond_seven_days` | session 记录必须带 `expires_at` |
| `holder_is_agent_seal` | `holder_is_agent_seal` | 记录的 holder 不得是 agent seal 地址 |
| `unknown_permission_in_record` | `unknown_permission` | 记录列出了共享表之外的权限 |
| `unknown_permission_requested` | `unknown_permission` | 请求列出了共享表之外的权限 |
| `unknown_kind` | `unknown_kind` | `kind` 既不是 `session` 也不是 `operator` |
| `signer_not_holder` | `signer_not_holder` | 请求的签名者不是记录的 holder |
| `session_outside_preset` | `unknown_permission` | session 的权限集必须落在预设之内 |
| `allow_session_subset_preset` | allow | session 可以只取预设的一个子集 |
| `session_issued_in_future` | `issued_in_future` | session 的签发时间超前于时钟太多 |
| `operator_issued_in_future` | `issued_in_future` | operator 的同一上界 |
| `allow_session_issued_at_skew` | allow | 少量时钟偏差仍在未来界之内 |
| `allow_operator_full_set` | allow | operator 可以持有完整预设 |
| `operator_lists_credentials` | `outside_operator_set` | `credentials` 不是 operator 权限 |
| `operator_lists_credentials_before_future_check` | `outside_operator_set` | 权限检查先于未来签发检查 |
| `session_issued_before_owner` | `issued_before_owner` | session 的签发早于 owner 取得所有权 |
| `operator_issued_before_owner` | `issued_before_owner` | operator 的同一条规则 |
| `allow_issued_at_owner_since` | allow | `issued_at` 恰好等于所有权边界时间被允许 |
| `owner_not_live_owner_before_issued_before_owner` | `owner_not_live_owner` | 现 owner 检查先于签发过早检查 |
| `permissions_with_brackets_in_strings` | `unknown_permission` | 含括号或冒号的权限字符串不会读成重复键 |
| `allow_wrong_eip55_checksum_owner` | allow | 只检查 20 字节，不检查 EIP-55 校验 |

错误的 EIP-55 校验被接受：只检查 20 字节。

`malformed_records` 一节固定记录解析器：每个条目都是三端解析器必须答复
`malformed_record` 的字节。记录中的数字是纯十进制整数，任何其他写法一律
`malformed_record`。

| 名称 | 固定什么 |
|---|---|
| `agent_id_without_0x` | 无 `0x` 前缀的 agent id |
| `owner_without_0x` | 无 `0x` 前缀的 owner |
| `unknown_field` | 已知字段集合之外的字段 |
| `negative_expires_at` | 负的 `expires_at` |
| `timestamps_beyond_the_safe_integer_bound` | 超出安全整数上界的时间戳 |
| `sixty_five_agents` | 超过 64 个上限的 agent 数 |
| `agent_listed_twice` | 重复列出同一 agent |
| `agents_key_missing` | 缺少 `agents` 键 |
| `agents_key_repeated` | `agents` 键重复 |
| `expires_at_decimal` | `expires_at` 写成 `1766369800.0` |
| `expires_at_exponent` | `expires_at` 写成 `1.7663698e9` |
| `expires_at_negative_zero` | `expires_at` 写成 `-0` |
| `issued_at_negative_zero` | `issued_at` 写成 `-0` |
| `record_as_array` | 整条记录写成 JSON 数组 |
| `permission_null` | `permissions` 字符串数组里的 `null` |
| `kind_lone_surrogate` | 单独的 \ud800 转义 |
| `kind_invalid_utf8` | 不是 UTF-8 的字节，以 `raw_hex` 给出 |
| `record_over_8kib` | 解析前先过 8 KiB 尺寸上限的记录；它的向量是一条普通记录加上 `pad_spaces: 9000` 字段，由生成器追加成同样数量的空格 |
| `record_base64_trailing_bits` | base64 带非零尾位的记录头 |
| `record_header_empty` | 出现却为空的 `header` 字段 |

记录是 JSON 对象：首个非空白字节不是 `{` 的任何顶层值（数组、字符串、数字、
BOM）在 serde 之前就被拒绝。记录解码后至多 8 KiB，先于解析拒绝。
`X-Delegation-Record` 头是规范的标准 base64：非零尾位或缺填充都是
`malformed_record`，出现却为空的头同样一律 `malformed_record`，在读它的每条
路由上如此。`signature_refusals` 一节固定签名解析器：恢复字节是 27、28、0 或 1，
其他一律 `malformed_record`（`signature_recovery_byte_37`）；`s` 超过 `n/2` 的
签名是 `not_owner_signed`，k256 的判定（`signature_high_s`，即 n−s 孪生签名并把
恢复字节翻转）。`signed_objects` 一节把对象规则固定到每一条签名的规范消息，不止
记录（`envelope_as_array`：写成 JSON 数组的生命周期 envelope 规范消息在 serde
之前就被拒绝；`signed_object_formfeed`：首字节检查跳过的空白仅限 JSON 空白
——空格、制表符、LF、CR——对象前的换页符由检查本身拒绝，serde 与签名 socket
也同样拒绝）。它的每个条目在 `expect` 里记 attestor 的判定，并在 `sign_socket`
里记签名 socket 自己的回答：socket 从不为非对象字节签名，一律 403 `reserved`，
请求 socket 的组件也因此知道自己的 protocol。

attestor、sealed 与 SDK 的测试都加载它，三边的编码与校验因此不会漂移。签名的
私钥不写入文件：每个密钥都是其角色标签的 keccak256，签名可确定性重生成。

同一文件的 `wire` 一节固定 attestor 的授权端点。每个路由给出它的名字、确切的
`X-Auth-Message` 格式、请求体、响应示例，以及用向量密钥签出的一个固定请求：

| 路由 | 端点 | 请求由谁签名 |
| --- | --- | --- |
| `list_owner` | `GET /delegations?owner=<owner>` | 属主的授权窗口 |
| `register` | `POST /delegations` | 记录本身的签名 |
| `revoke_owner` | `POST /delegations/revoke` | 属主的授权窗口 |
| `revoke_holder` | `POST /delegations/revoke` | 持有者的授权窗口 |
| `revoke_all` | `POST /delegations/revoke-all` | 属主的授权窗口 |
| `revoked` | `GET /delegations/revoked?owner=<owner>&since=<unix>` | 属主的授权窗口 |

attestor 的路由测试就发送这些
请求本身，因此 sealed 与 SDK 按示例对接；改了路由而不改这一节，attestor 的
测试会失败。

## 从记录启动与停止

记录授权的启动与停止请求以 attestor 自身的 app 身份送达 sandbox
provider，费用记在属主名下，持有者因此不需要属主的钱包。启动与停止都需要
属主的沙箱授权：把 `start` 与 `stop` 授予 `GET /config` 以 `sandbox_grantee` 公布的地址
（attestor 的 admin 签名者；未配置时为 `null`）。console 通过
`POST /sandbox-grant` 替属主完成这件事，转发属主签名的授权 envelope；
`GET /sandbox-grant?owner=` 查看当前授权，`DELETE /sandbox-grant` 以同样的
方式撤销。两个中继都收请求绑定的 envelope：`POST /sandbox-grant` 在
envelope 之外附带授权请求体（`{"sandbox_envelope": …, "body": "…"}`），
envelope 的 `action` 为 `POST:/api/grants`，`body_sha256` 是该请求体字符串的
哈希，请求体逐字节转发给 provider；`DELETE /sandbox-grant` 只收 envelope，
其 `action` 为 `DELETE:/api/grants/<resource_id>`（envelope 里的原字符串，
逐字节一致），`body_sha256` 为零字节的哈希；两者都要指明 provider，携带
旧式动词 action 时以 400 `request_binding_required` 拒绝。
`GET /sandbox-grant?owner=` 不变。没有授权时，记录的 `POST /start` 与
`POST /stop` 在排队之前就以 409 `sandbox_grant_missing` 拒绝——启动需要
`start` 动作，停止需要 `stop` 动作，因此属主要想通过记录启停，就需要给 app 身份同时授予这两个动作（若属主在 API 检查之后、worker 调用之前撤销
授权，启动会以停止告终，发出一条 `sandbox_grant_missing` 警告）。
provider 接受 attestor 的 app 身份作为 `/stop` 的管理员。
provider 拒绝的停止与心跳清扫通过同一张映射表读取 provider 的 `state` 与
`desired_state`：`error`、`build_failed`、`destroyed`、`destroying`，
以及任何 `desired_state` 为 `destroyed` 的沙箱是 Broken；`started` 是
Up；`started` 或 `starting` 而 `desired_state` 为 `stopped` 或
`archived` 的是 Draining；已知且未 Broken 的沙箱（`stopped`、`stopping`、
`archived`、`archiving`、`starting`、`restoring`、`creating`、
`pulling_snapshot`、`pending_build`、`building_snapshot`、`pending`）若
`desired_state` 为 `started` 则是 Starting（仍在向 `started` 移动，包括
`restoring`、`starting`、`pending` 和带启动请求的 `archived`）；不带
`started` 意图的 `starting`、
`restoring`、`creating`、`pulling_snapshot`、`pending_build`、
`building_snapshot`、`pending` 是 Up；`stopped`、`stopping`、`archived`、
`archiving` 是 Down；其他状态无论 `desired_state` 是什么都一律是 Unknown。
对被拒绝的停止：Up 与 Draining
保持原阶段（Failed 行在沙箱运行时回到 Running），记
`lastProvisionError` "stop refused: <reason>" 并发一条警告；Down 标记为
Stopped；Broken 或已消失的标记为 Failed；Starting 与 Unknown 保持原阶段
并发警告。清扫的每一个结论都取自这张表，并且先停沙箱、再写行：Broken 是 Failed，
且只有 provider 报告 `error` 或 `build_failed` 才删除（`admin_delete`）；已消失是
Failed；Down 标记 Stopped；Up 与 Draining 探测 `/healthz`：探测失败不会删除
沙箱——Draining 中的（provider 正在把它移向 `stopped` 或 `archived`）记为
Stopped，纯粹的 `started` 记为 Failed，
除 agent 应答之外每种情况各发一条警告；不能上报的容器
保持不动；Starting 保持原阶段，因此仍在向 `started` 移动的沙箱不被过期心跳
停掉，而是被半小时启动上限停掉——上限从清扫第一次看到沙箱处于启动状态的那一
趟算起，沙箱离开启动状态后重新计时。停止调用本身失败时，行保持原阶段并发一
条警告，下一趟重试，因此没有沙箱在仍在计费时被记成已停。属主的停止先问
provider：行是 Stopped 或 Failed 而沙箱仍在运行的，照样停下，并把结果写进行。
始终没有启动起来的恢复以 Stopped `resume_not_started` 收场，因此普通的启动可
以再试；行仍为 Submitted 时启动起来的容器照样能上报。
沙箱绝不会因为太慢而被销毁。属主签名与 v1 操作者
（`AgenticID.Operator.v1`）的请求不受影响：与从前一样转发各自的
envelope，从不查询这项授权。attestor 以自身 app 身份签名的每个调用——
记录授权的启动与停止、管理删除及其他一切 `HttpSandbox`
调用——同样按请求绑定：`action` 是实际发送的 `METHOD:path[?query]`，
`body_sha256` 是实际请求体字节的哈希（无请求体时为零字节的哈希）。记录
签名的启停 envelope 最多 300 秒内有效，且带一个非空 nonce：只用一次，
至多 128 个字符。

启动围栏对记录只有一个权威：属主。记录的启动或停止以属主的名义行事，
从不制造"操作者的沙箱"；boot 记录了操作者的沙箱由该操作者重建，与记录无关。
超出 9007199254740991（2^53-1，JSON 安全整数上界）的时间戳列入
`malformed_records`：任何解析器都不接受它，且各处的加法均为有检查的
运算（共享表与向量文件中的 `record_timestamp_max`）。

## 传输与服务（attestor）

持有者按属主的方式签署请求本身——同样的 `X-Auth-Message` /
`X-Auth-Signature` 头或沙箱信封——并把记录一并呈交：
`X-Delegation-Record`（记录 JSON 的 base64）与 `X-Delegation-Signature`
（0x 十六进制，属主对记录的 EIP-712 签名）。属主签名的请求不变；不带记录头的请求只接受属主（生命周期路由另接受 v1
操作者的 envelope，与 v0.6.2 相同）。

| attestor 路由 | 权限 | owner | `session` 记录 | `operator` 记录 | v1 操作者 |
|---|---|---|---|---|---|
| `GET` / `POST /settings` | `settings` | 可 | 可 | 可 | 不可 |
| `GET` / `POST /credentials`、`GET /credentials/pending` | `credentials` | 可 | 可 | 不可 | 不可 |
| `GET /credentials/notify` | `status` | 可 | 可 | 不可 | 不可 |
| `POST /credentials/notify` | —（属主亲签） | 可 | 不可 | 不可 | 不可 |
| `GET /deployments?owner=` | `status` | 可 | 可 | 可 | 不可 |
| `POST /start`（`action=start`，恢复）、`POST /stop` | `start` / `stop` | 可 | 可 | 可 | 同 v0.6.2 |
| `POST /start`（`action=create`）、`POST /reset`、`POST /retry` | —（属主亲签） | 可 | 不可 | 不可 | 同 v0.6.2 |
| `GET /delegations` | `status` | 可 | 可 | 不可 | 不可 |
| `POST /delegations/revoke-all` | —（属主亲签） | 可 | 不可 | 不可 | 不可 |
| `POST /delegations`（注册） | 记录自身的签名 | | | | |
| `POST /delegations/revoke` | — | 可 | 自己的记录 | 自己的记录 | 不可 |
| `GET /delegations/revoked` | 无（公开的 id 与截断点） | 可 | 可 | 可 | — |

资金与所有权从不接受记录：`POST /deploy`、`POST /clone`、`PUT /operator`、
`POST /credentials/notify`、`POST /retry` 以及所有 AgenticID 合约调用都忽略
委托头。记录的持有者只能签 `POST /start`（恢复）与 `POST /stop`；创建、重建
与重试算力仍由属主亲签；`POST /retry` 仅接受属主自己的信封。

attestor 记住它接受的每个记录（owner、holder、kind、agents、permissions、
`issued_at`、`expires_at`、`id`、首见与末见时间、其签名），撤销状态与其余
attestor 状态一样存在自己的表里。`last_seen` 每条记录至多每五分钟移动一次。
列表路由按 indexer 保持为最新的属主与易主时间判定各行——不逐行读链；而动作路由
（start、stop、settings、凭证写入）仍从链上读取当前属主。属主路径上的
`GET /credentials/pending` 同样读取 indexer 的属主，因此在 indexer 观察到出售
之前的几秒里，卖家仍会看到已售 agent 的待处理数量。`GET /delegations?owner=0x…`
列出它们及状态（`active`、`expired`、`revoked`），属主签名或由含 `status` 的
`session` 记录持有者签名。

`POST /delegations` 注册 attestor 尚未见过的记录，让持有者在第一次请求之前
即可使用：请求体为 `{"record": <记录的传输 JSON>, "signature": "0x…"}`
（属主对记录的 EIP-712 签名），不带任何鉴权头。签名恢复为记录属主、无需请求
上下文的规则全部成立（格式正确、kind 正确、`operator` 的 `agents` 非空、
session 预设、`operator_allowed`、session 七天上限、`issued_at` 最多
`now + 300`），且该属主是每个所列 agent 的在链属主——对不带 `agents` 的
`session` 记录则是至少拥有一个部署，即被接受。答复是存储后的行，与
`GET /delegations` 的一行完全一致；再次注册同一 `id` 答复同一行。持有
存储行数到达 500 的属主得到 429 `too_many_records`。

注册拒绝：已过期的记录一律 400；
不带 `agents` 的 `session` 记录且其属主没有部署时为 403
`owner_has_no_deployment`。属主的容量按存储的每一行计数——注册、在别的
路由上首次见到、墓碑行——检查与插入是原子的；到达 500 行时注册与墓碑
答复 429 `too_many_records`，其余路由对这样的记录同样答复 429
`too_many_records`：未被 attestor 存储的记录不能生效，而每一个生效过的
记录都始终有存储并随时可撤销。每次计入容量前都会清理记录过期超过
7 天的行，容量因此只计近期的行；永不过期且已撤销的记录留存。

`POST /delegations/revoke` 撤销一个 id：属主签名，或由该记录自身的持有
者携带记录头签名（持有者可撤销自己；撤销存储在另一属主名下的记录得到
401）。撤销未见过的 id 时以签名属主为该行存下墓碑记录，日后该 id 一旦出现
即被拒绝；墓碑要求其属主拥有部署，否则答复 403 `owner_has_no_deployment`，
容量已满时答复 429 `too_many_records`。持有者签署的撤销只在其属主拥有部署
时才存入呈交的记录。墓碑只出现在 `GET /delegations/revoked`，绝不进入属主
的列表——列表只显示 attestor 见过的记录。
`POST /delegations/revoke-all` 仅属主签名（`{"owner", "kind"}`，`kind` 为
`session` 或 `operator`），按 id 撤销 attestor 见过的该属主该类别的每一条
记录，并以截断点拒绝该属主在调用时刻之前签发的一切该类别记录，无论是否
见过；其时间戳必须严格晚于该属主同类别的上一次被接受的 `revoke-all`
请求的时间戳（截断点按属主与类别各自保存，同样跨重启保存），截获的请求因此无法
重放来再次登出属主，重放的答复指名其类别。
`GET /delegations/revoked?owner=&since=`
返回撤销的 id、`session_cutoff` 与 `operator_cutoff`（该类别的 `revoke-all`
未被接受前各自为 null）和 `as_of`（attestor 读取它们时的时钟），供 sealed 的
拉取，每 60 秒一次；下一次拉取从 `as_of` 减 60 秒开始，答复在路上时写入的撤销
不会漏掉。sealed 上一次成功拉取超过 5 分钟时一律答复 503
`revocations_stale`，拒绝一切记录。撤销与截断点在重启后仍然生效。

消息为 EIP-191，300 秒窗口：`0GDelegations:<chainId>:<contract>:<owner>:<ts>`
（列表）、`0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<ts>`（撤销
一条）、`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<ts>`
（撤销一类，`kind` 为 `session` 或 `operator`）。`<chainId>` 是链的十进制
id，`<contract>` 是 attestor 所服务的 AgenticID 地址（小写）；点名其他链或
其他合约的消息被拒绝，为一个网络签出的签名因此无法在另一个网络重放。
`0GDeployments:<owner>:<ts>` 沿用 v0.6.2，不变。

`POST /provision` 在启动答复中附带第二个属主事实：`owner_since`，
即当前属主获得该 agent 的 unix 时间，从未易主时为 0，当前读不到转账区块时
为 null。sealed 不再只靠 provision 读取，而是在每次撤销拉取时刷新：
`GET /delegations/revoked` 接受可选的 `seal=<sealId>`，带上它时答复携带该
agent 的 `owner_since`（从未易主为 0，当前读不到为 null）。`owner_since`
为 null 期间，sealed 拒绝该 agent 的一切记录，以绝不用上一任属主签发的记录。

已知限制（有意保留）：签发时间被签名人填到未来的记录在那一刻到来之前被拒绝
（`issued_in_future`），更早的 `revoke-all` 不会终结它——截断点只对调用者声明的
时刻负责，而它可以早于一条填到未来的记录。按 id 撤销那条记录即可终结它。

## 浏览器来源（CORS）

`ATTESTOR_CONSOLE_ORIGINS` 列出 attestor 允许跨域应答的 console 来源
（逗号分隔，默认空 = 与从前一样没有 CORS 头）。被允许的来源获得仅含该来源的
`Access-Control-Allow-Origin`，方法 `GET`、`POST`、`PUT`、`DELETE`，以及 SDK
发送的头（`X-Auth-Message`、`X-Auth-Signature`、`X-Delegation-Record`、
`X-Delegation-Signature`、`X-Agentic-Client`、`Content-Type`），并对上述路由的
预检作出应答。永不允许 Credentials，
不从 Cookie 读取任何东西。`console_origins` 是 attestor 自己的白名单——
每个部署只为自己的来源应答，其他组件不沿用。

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
7 天的有效期上限与退出登录（本设备 `revoke`、全部按类别的 `revoke-all`）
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
  `0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<unix>`，属主签名，
  或由该记录自身的持有者签名并附上记录两个头——即便此时 `<owner>` 也是
  记录的 owner，永不是签名者地址。
- `POST /delegations/revoke-all`——属主签名
  （`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<unix>`）；
  此刻之前发行的该类别每条记录都被拒绝。
- `GET /delegations/revoked?owner=<address>&since=<unix>` 完成 attestor 侧。

SDK 也会读取 `GET /delegations/revoked?owner=&since=`
（`ag.delegations.revoked(since)`）。

本设备退出 = 登录以 holder 签名撤销自己的记录，然后忘掉密钥；全部退出 =
钱包签名的 `revoke-all`（本设备密钥随之一并忘掉）。`ag.delegations`
提供 `list`、`revoke`、`revokeAll`。