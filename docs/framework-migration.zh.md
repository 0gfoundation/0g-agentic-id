# 框架迁移：openclaw、hermes、prime-agent 迁到 0g-harness

[English](framework-migration.md)

所有 agent 都跑在 0g-harness 上。openclaw、hermes、prime-agent 已下线：deploy、reset、start 都不再为它们创建容器。在这三个框架上 mint 的 agent 保留身份和数据：它第一次在 0g-harness 镜像上启动时，sealed 把它的 iData 转成 0g-harness 的 role。sealed 只带 0g-harness 一个 adapter，本仓库不构建已下线框架的镜像。

## 什么时候转换

在它下一次新建沙盒时：reset、首次 start 或 retry。每次新建都签 0g-harness 镜像（SDK、CLI、web 控制台都一样），`/reset`、`/start` 以及新建了容器的 `/retry` 会在 agent 的 deployment 行上记下 `0g-harness`。0.6.0 以前的 attestor 还提供已下线的框架，它配的 sealed 不会转换：对着这样的 attestor，SDK 和 CLI 照旧用 agent 自己框架的镜像新建（`createTarget`）。恢复一个已停止容器的 start 运行的是该容器自己的镜像，所以还在旧容器上的 agent 会一直在那里运行，直到被 reset。发版通知列出旧镜像和 owner 需要 reset 的截止日期；过了日期旧镜像下架，`/provision` 拒绝它们（"the image was retired; reset required"）。

## 数据去哪里

agent 的 `framework` role 写着它的数据来自哪个框架；sealed 读取它（`sealed/legacy_migration.go`），对 0g-harness 同名的 role（`APPEND_SYSTEM.md`、`skills/`）原样恢复，其余的由转换器转换（`sealed/internal/framework/harness/legacy`）：

| 旧 role 和文件 | 在 0g-harness 里 |
|---|---|
| openclaw `workspace/SOUL.md`、hermes `SOUL.md` | 人设 `APPEND_SYSTEM.md` |
| openclaw `workspace/MEMORY.md`、`USER.md`、`DREAMS.md`；hermes `memories/*.md`；prime-agent `harness_state.json` | 各成 `memory/` 里的一条记忆（`legacy-<框架>-<名字>.md`，列入 `MEMORY.md`）；`USER.md` 是 `user` 类，其余是 `reference` 类 |
| openclaw `workspace/skills/<名字>/`；hermes `skills/<分类>/<名字>/`，包括子分类下的（`mlops/inference/vllm/`）（hermes 把技能放在分类文件夹里，0g-harness 只认 `skills/<名字>/`） | `skills/<名字>/`，原样；分类文件夹从 `skills/` 里移走 |
| prime-agent 的 `APPEND_SYSTEM.md` 和 `skills/`、hermes 的 `skills/<名字>/` | 原样恢复（同一个 role） |
| 这些 role 里的其他文件（openclaw 的 `AGENTS.md`、`TOOLS.md`、`IDENTITY.md`、canvas 等）、hermes 分类文件夹里的其余内容（它的 `DESCRIPTION.md`、`skills/` 里已有同名技能的技能）、0g-harness 不跟踪的技能（以点开头的名字）、转换器不认识的 role | `skills/legacy-<框架>/`，原样，保持原来的路径，附一份列出它们的 `SKILL.md` |

转换出的记忆不带 `trusted_by`：harness 把它算作当前 owner 的并补上标记。另有一条记忆 `legacy-<框架>.md`，告诉 agent 它原来的人设、记忆、技能和文件现在在哪里。

不转换的：`framework` role、mint 种子（`persona`）和旧的配置 role（`openclaw.json`、`config.yaml`、`models.json`、`settings.yaml`）。它们存的是设置，不是 agent 的数据；种子照常由 0g-harness 自己的 `HandleLegacy` 处理，模型由 owner 的设置文档决定。转换后的第一次提交不再带种子和配置 role，`framework` role 改写成 0g-harness（见下文）。对话记录不是 iData：它留在旧容器的磁盘上，不迁移。

## `framework` role

每个 agent 都保留一条写着 0g-harness 的 `framework` role（`sealed/internal/framework/harness/binding.go`）。这个 sealed 只跑 0g-harness，不靠它选择 adapter；0.6.0 以前的 sealed 靠它选，没有这条 role 的 agent 会被当成 openclaw，而它的 0g-harness 镜像里没有 openclaw。所以这条 role 让 agent 还能在旧 sealed 上启动：owner 在设置里选了旧版本，或者 0.6.0 被下架。SDK mint 时写 `{"name":"0g-harness","schema_version":1}`；写着 0g-harness 的 role，sealed 保持链上原样；写着 `dsh`（0g-harness 的旧名）或已下线框架、或者没有这条 role 时，sealed 在 agent 下一次提交时写入这条记录。即使它等于 adapter 的默认值，上传时也保留。

写着其他框架名、或者解析不了的 `framework` role 会让启动失败：0g-harness 读不了那个 agent 的数据。没有 `framework` role、但 iData 里有某个已下线框架独有的 role 的 agent（openclaw 的 `workspace/`、`workspace/skills/`、`workspace/canvas/`、`openclaw.json`；hermes 的 `SOUL.md`、`memories/`、`config.yaml`；prime-agent 的 `harness_state.json`、`models.json`），按那个框架转换；同时有两家独有 role 的会让启动失败（`legacy.FrameworkOf`）。

## 转换失败时

转换器先读完所有 role 和条目，再写任何东西。任何 role 或条目下载、解密失败，或者结果超出大小限制（一条记忆超过 64 MiB 的跟踪文件上限、legacy 技能超过单个技能条目的打包上限），启动就失败。这时什么都不提交，链上的旧 role 原样不动，下次启动再试。下载失败算临时错误（loader 会重试启动）。

转换后的第一次提交上链之前（比如 seal 钱包的 gas 不够），链上还是旧 role。这时同一个容器重启，会保留磁盘上的内容（转换结果和 agent 之后的改动），不再重新转换：转换成功后在容器自己的磁盘上留一条记录（`converted.json`：seal id、owner、框架、读过的链上条目），同一个 owner、链上条目没变时启动就保留磁盘。reset（新容器）、换了 owner 或链上条目变了，会重新转换。

## 平台其他部分

- attestor：`ATTESTOR_FRAMEWORKS` 只列 `0g-harness`，默认也是它；列了已下线的框架名会启动失败。deploy 的 iData 不需要 `framework` role；写着 attestor 不提供的框架名的会被拒绝。operator 为记录在已下线框架上的 agent 新建容器时，用 0g-harness 的镜像（`shared/src/retired_frameworks.rs`）；为这样的 agent 新建了容器的 `/retry` 会记下 `0g-harness`。
- SDK：`defaultIData` 是写着 0g-harness 的 `framework` 记录加上 `persona` 种子（要求有这条记录的 0.6.0 以前的 attestor 也收），deploy 拒绝 `framework` role 写着其他框架的 iData。每次新建都签 0g-harness 镜像，只有对着 0.6.0 以前的 attestor、agent 记录的框架它还提供时例外（`createTarget`）；`framework` 参数已去掉。
- CLI：deploy 向导和 `reset` 不再问框架，列表也不显示框架；reset 一个已下线框架上的 agent 时会提示这次会把它迁到 0g-harness（对着 0.6.0 以前的 attestor 不提示，那里 agent 保留原框架）。

## 移除

等所有链上都没有绑定已下线框架的 agent 后，删除 `sealed/internal/framework/harness/legacy`、`sealed/legacy_migration.go` 及其测试、`attestor/crates/shared/src/retired_frameworks.rs`，以及所有 `LEGACY(framework-migration)` 标记（`git grep -n 'LEGACY(framework-migration)'`），其中包括 SDK 和 attestor 对 iData `framework` role 的检查，以及 SDK、CLI 里给还在旧容器上的 agent 和 0.6.0 以前的 attestor 用的分支。转换后的数据在 0g-harness 自己的 role 里，不受影响。只要还有链上列着 0.6.0 以前的 sealed，写着 0g-harness 的 `framework` 记录就保留。
