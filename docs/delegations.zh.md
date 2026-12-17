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
| `permissions` | [`operator-permissions.json`](./operator-permissions.json) 中的名字 |
| `expires_at` | Unix 秒；`session` 最多 `issued_at` + 7 天；`operator` 0 = 无期限 |
| `issued_at` | Unix 秒 |
| `id` | 创建方选择的 32 随机字节；撤销按名字引用它 |

`session` 类型是属主自己的浏览器密钥：以属主身份行事，权限固定为共享表
`delegations.session_preset` 的一组（`status`、`session`、`logs`、`settings`、
`credentials`、`merge`、`start`、`stop`）。`operator` 类型是另一方的钱包，以
自身身份行事，与 0.6.3 的运行时操作者一致。

资金与所有权不委托：所有 AgenticID 合约调用（含转账）、`POST /clone`、授权写入与
通知地址，始终只认属主自己的签名。

## 校验

三种语言各有一个纯函数（attestor 的 `check_delegation`、sealed 的 `Check`、SDK 的
`checkDelegation`）：函数内部不访问网络与链，现任属主由调用方传入，撤销是查询。
输入：记录、其 65 字节签名、请求签署者、目标 agent 的 seal id 与 agentSeal 地址、
现任属主、动作的权限名、当前时间、EIP-712 域，以及撤销 id 查询。当以下规则全部成立时，
`holder` 签署的请求被允许：

1. 记录格式合法；
1. EIP-712 签名恢复出 `owner`；
1. `holder` 不是该 agent 的 agentSeal 地址；
1. `kind` 是 `session` 或 `operator`；
1. `operator` 的 `agents` 非空；
1. `agents` 非空时目标 agent 在其中；
1. 所有权限名（记录中的与请求的）都在共享表中；
1. `session` 记录只列 session 预设内的权限（子集可以）；
1. `session` 记录在签发后 7 天内到期，且必须有到期时间；
1. `issued_at` 最多比 `now` 早 300 秒（容忍时钟偏差），两种类型都查；
1. `owner` 是传入的现任属主；
1. 请求签署者是 `holder`；
1. `now < expires_at`（0 = 无期限，仅限 `operator`）；
1. `id` 未被撤销；
1. 请求的权限在列表中。

第一条不成立的规则即为拒绝原因：`malformed_record`、`not_owner_signed`、
`holder_is_agent_seal`、`unknown_kind`、`empty_agents_operator`、
`agent_out_of_scope`、`unknown_permission`、`outside_session_preset`、
`session_expires_beyond_seven_days`、`issued_in_future`、`owner_not_live_owner`、
`signer_not_holder`、`expired`、`revoked`、`missing_permission`。三种语言的校验按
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
`expires_at`），三端的解析器都必须拒绝。attestor、sealed 与 SDK 的测试都
加载它，三边的编码与校验因此不会漂移。签名的私钥不写入文件：每个密钥都是其角色
标签的 keccak256，签名可确定性重生成。

## 读取 0.6.3 操作者授权

已存储的 `AgenticID.Operator.v2` 指令可读取为其唯一 agent 的 `kind: operator`
记录：owner 相同，holder 为操作者，`agents` 为指令的 seal id，权限名、
`expires_at`、`issued_at` 沿用指令，`id` = 指令精确字节的 keccak256。属主无需
重签任何东西；0.6.3 授权的写入与提供方式不变。授权先通过 0.6.3 自身的签名验证，
再由校验的规则那一半裁决请求（向量文件为这条路径固定了一例 `allow` 与一例
`missing_permission`）。

后续 PR 再接入传输与服务（attestor 路由、撤销、sealed 请求处理、浏览器流程）。
