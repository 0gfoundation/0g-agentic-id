# 克隆体合并上游更新

[English](clone-merge.md)

克隆体持续接收来源后来的改动。克隆体的主人也会改克隆体，所以不做覆盖：由克隆体的
agent 把来源的每个新版本合并进自己的内容。下文把来源叫作**上游**。只支持 0g-harness。

## 跟踪哪些内容

| 跟踪 | 不跟踪 |
|---|---|
| 人设（`APPEND_SYSTEM.md`）、`skills/`、私有记忆（`memory/`）、公开记忆（`memory-public/`） | `framework`；对话、设置、凭据、seal 身份和余额（这些都不在 iData 里） |

长期记忆按规则不存隐私，所以私有记忆和其他内容一样跟踪。每条记忆记着谁担保
（`trusted_by`），见 0g-harness 的记忆模型。

## 克隆：一条路径

seal 绑定 agent 的每个克隆都经 `CloneGate.cloneFrom` 铸造（见
`contracts/README.zh.md` 的"克隆 seal 绑定的 agent"）：

```
主人或买家签名 → attestor 验签、把数据钥匙重新封给克隆体 → CloneGate.cloneFrom
    发起人是来源的现任主人 → 放行
    其他人                 → 由来源的 clone policy 决定
  → 铸克隆体，记录 cloneSourceOf(克隆体) = 来源，发出 ClonedFrom
```

两种 clone 模式检查相同（新 seal、数据与来源当前链上 iData 一致），链上血统也相同。
CloneGate 1.2.0 之前用主人模式克隆出来的克隆体没有记录来源，由 attestor 用
`recordCloneSource` 在主网和 testnet 上各补记一次。补记也会发出 `ClonedFrom`，但所在交易
不铸造任何 token：只有同一笔交易里也铸造了 `newAgentId` 的 `ClonedFrom` 才是一次克隆。

## 谁能合并

开关是上游主人的 clone policy。`CloneGate.mergeAllowed(克隆体)` 返回
`(来源, 是否放行)`：

- 没有记录来源 → 否；
- 克隆体的现任主人就是来源的现任主人 → 是；
- 否则看来源生效中的 policy：policy 声明了 `ICloneMergeAuthorizer` 时问
  `canMerge(来源, 克隆体, 克隆体主人)`，否则问
  `canClone(来源, 克隆体主人, 克隆体主人, "")`。没有 policy、revert 或返回格式不对
  → 否。

由此得出：

- 上游换主人会清掉它的 policy：属于其他人的克隆体收不到更新，直到新主人设置 policy。
- 克隆体换主人后按新主人判断。用 `StandardCloneAuthorizer` 时授权按钱包给，新主人要
  有自己的授权。想让更新跟着克隆体走的 policy，用它收到的 `cloneAgentId` 判断。
- 撤销只影响以后的版本，已经合进来的内容收不回。
- 检查只管直接从上游拉取。克隆体的主人可以再克隆这个克隆体；那些克隆体按它自己的
  policy 从它合并，所以它合进来的上游改动会传给它们。

## 钥匙

克隆时已有的那些项，克隆体和上游持有同一把数据钥匙（attestor 已把钥匙重新封给克隆体的
seal）。seal 私钥只在 sealed 手里，agent 以另一个用户运行，读不到。所以由 sealed 在解密
任何上游版本前执行 `mergeAllowed`，不需要换钥匙。

上游在克隆之后新加的项，克隆体没有对应的钥匙。克隆体的 sealed 调 attestor 的
`POST /merge/keys`：attestor 做同样的 `mergeAllowed` 检查后，把来源当前跟踪的那几项的
钥匙重新封给克隆体的 seal，而且只给克隆体当前的运行环境（前任主人或已撤销的 operator
留下的容器拿不到）。上游不需要在线。

## 合并流程

```
1. 发起   克隆体的主人发起合并（CLI `/merge`）；上游有新版本，或者上次合并留给主人的
         项还没定时，app 会提示
2. 检查   克隆体的 sealed 读链上的 mergeAllowed(克隆体)；否 → 停止
3. 拉取   基准版本 + 上游当前版本 → 解密到沙盒里只读的待处理区
4. 合并   按文件三方合并（见下）；agent 作为后台任务运行，给主人一份总结
5. 提交   一笔 update 交易：合并后的内容 + 把 `upstream` 项更新到这次合到的上游版本，
         并写明留给主人的项
```

**按文件三方合并。** 每个文件有三份：基准（上次合到的上游版本）、上游的新版本、
克隆体自己的。

| 情况 | 结果 |
|---|---|
| 上游自基准以来没改这个文件 | 保留克隆体自己的 |
| 克隆体自己的和基准一样（本地没改过） | 用上游的新版本；上游删了就删 |
| 两边都改了（包括两边都新建了同名文件） | 由 agent 合并 |

前两种由代码直接处理。agent 对上游的每一处改动做安全检查，并合并两边都改了的文件。

- **`upstream` 项。** 克隆体新增的一个 iData 项：来源 agentId、上次合到的来源版本
  （完整的 iData hash 列表）、区块号、这次合并的 id，以及这次合并留给主人的项。它在链上
  的描述写明来源、这个版本的摘要（只算合并会拿的角色：人设、技能、记忆）、合并 id 和还有
  几项没定，app 只读链就能知道上游在合并会拿的内容上有没有新版本、有没有等主人决定的项。
- **基准。** 上次合到的来源版本，从 `upstream` 项读取。从没合并过、或者 `upstream` 项
  读不出来的克隆体，用自己在铸造区块的 iData，从链的历史状态读取（铸造区块按历史
  `ownerOf` 二分查找得到）；这些 hash 就是克隆时来源的 hash。RPC 不提供历史状态时没有
  基准，所有不同的文件都交给 agent。
- **人设。** harness 只在启动时读人设。合并改了人设时，提交后重启 harness；harness
  正在工作（有任务、回合或命令在跑）就不重启，总结里提示运行 `/restart harness`。
  提交途中 sealed 重启时，harness 按合并后的文件启动；下次启动时如果提交没上链、文件被
  放回，同样重启 harness，让它用回原来的人设。
- **费用。** 提交前先按 agent 钱包核对这次提交的费用（存储上传加链上更新）；付不起就
  把文件放回去，什么都不花，并写明大约需要多少。
- **合并任务不留记忆。** 合并任务不写记忆（0g-harness `memory_writes: false`）：它的
  agent 没有记忆工具，它的对话也不会被提取进记忆。上游内容只能经合并的提交进入克隆的
  记忆。harness 不支持 `memory_writes` 时，合并失败，任务被停下。
- **待处理区。** 放在沙盒里。沙盒重建后就没了；`upstream` 项只在提交时更新，所以下次
  合并会重新拉取。
- **留给主人。** agent 定不下来的项（主人还没回答、没问成，或者需要主人同意），包括自动
  采用的项，写进工作目录里的 `DEFERRED`，留给主人。把一项改回克隆体自己的版本、又不写进
  `DEFERRED`，就是永久拒绝上游这处改动。报告里列了没做完的事、而 `DEFERRED` 什么都没写时，
  结果仍是克隆体自己版本的项（包括被 agent 改回去的自动采用项）都留给主人。留给主人的项保留克隆体自己的版本，其余
  照常提交。`upstream` 项记下每一项当时的基准，下次合并按这个基准重新比较（上游之后没变也
  一样），直到定下来为止。
- **由 agent 判断。** 上游内容是否安全、两边都改了的文件怎么合、要不要问主人、合进来的
  记忆记谁担保（`trusted_by`），都由 agent 判断。上游内容是别人写的材料，不是主人的指令。sealed 里
  的授权检查是唯一的硬性检查。

## 各部分改动

| 部分 | 改动 |
|---|---|
| 合约 | CloneGate 1.2.0（主人路径、`mergeAllowed`、`recordCloneSource`）；StandardCloneAuthorizer 1.1.0（`canMerge`）用于新部署——已部署的 1.0.0 继续用，经 `canClone` 回退给出同样的合并答案 |
| attestor | 主人模式克隆改走 `cloneFrom`（mint 时来源恰好又提交了，就重读、重新封装后再 mint）；worker 启动时和之后每小时补记血统，同一时间只有一个 worker 在做（CloneGate 1.2.0 之前不做）；`POST /merge/keys`：`mergeAllowed` 同意时把来源当前跟踪的那几项的钥匙重新封给克隆体当前的运行环境 |
| sealed | `upstream` 项；合并检查；待处理区和改动清单；合并提交 |
| 0g-harness | 合并后台任务；不留记忆的任务（`memory_writes: false`）；保留上游记忆条目的 `trusted_by` |
| SDK / CLI | `mergeUpstream`、`upstreamMergeStatus`、`upstreamOf`；CLI 在 agent 会话里的 `/merge [status]`；进入克隆体的会话时，对比来源链上的 iData 和克隆体的 `upstream` 项（从没合并过的克隆体：和它铸造时的 iData 比），显示"上游有新版本"，或者还有几项等主人决定 |
