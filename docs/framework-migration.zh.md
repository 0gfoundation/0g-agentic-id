# 框架迁移：openclaw、hermes、prime-agent 迁到 0g-harness

[English](framework-migration.md)

所有 agent 都跑在 0g-harness 上。openclaw、hermes、prime-agent 已下线：deploy、reset、start 都不再为它们创建容器。在这三个框架上 mint 的 agent 保留身份和数据：它第一次在 0g-harness 镜像上启动时，sealed 把它的 iData 转成 0g-harness 的 role，第一次提交后链上记录它是 0g-harness agent。

## 什么时候转换

在它下一次新建沙盒时：reset、首次 start 或 retry。每次新建都签 0g-harness 镜像（SDK、CLI、web 控制台都一样），`/reset` 和 `/start` 会在 agent 的 deployment 行上记下 `0g-harness`。恢复一个已停止容器的 start 运行的是该容器自己的镜像，所以还在旧容器上的 agent 会一直在那里运行，直到被 reset。发版通知列出旧镜像和 owner 需要 reset 的截止日期；过了日期旧镜像下架，`/provision` 拒绝它们（"the image was retired; reset required"）。

## 数据去哪里

sealed 对 0g-harness 同名的 role（`framework`、`APPEND_SYSTEM.md`、`skills/`）原样恢复，其余的由转换器转换（`sealed/internal/framework/harness/legacy`）：

| 旧 role 和文件 | 在 0g-harness 里 |
|---|---|
| openclaw `workspace/SOUL.md`、hermes `SOUL.md` | 人设 `APPEND_SYSTEM.md` |
| openclaw `workspace/MEMORY.md`、`USER.md`、`DREAMS.md`；hermes `memories/*.md`；prime-agent `harness_state.json` | 各成 `memory/` 里的一条记忆（`legacy-<框架>-<名字>.md`，列入 `MEMORY.md`）；`USER.md` 是 `user` 类，其余是 `reference` 类 |
| openclaw `workspace/skills/<名字>/`；hermes `skills/<分类>/<名字>/`，包括子分类下的（`mlops/inference/vllm/`）（hermes 把技能放在分类文件夹里，0g-harness 只认 `skills/<名字>/`） | `skills/<名字>/`，原样；分类文件夹从 `skills/` 里移走 |
| prime-agent 的 `APPEND_SYSTEM.md` 和 `skills/`、hermes 的 `skills/<名字>/` | 原样恢复（同一个 role） |
| 这些 role 里的其他文件（openclaw 的 `AGENTS.md`、`TOOLS.md`、`IDENTITY.md`、canvas 等）、hermes 分类文件夹里的其余内容（它的 `DESCRIPTION.md`、`skills/` 里已有同名技能的技能）、0g-harness 不跟踪的技能（以点开头的名字）、转换器不认识的 role | `skills/legacy-<框架>/`，原样，保持原来的路径，附一份列出它们的 `SKILL.md` |

转换出的记忆不带 `trusted_by`：harness 把它算作当前 owner 的并补上标记。另有一条记忆 `legacy-<框架>.md`，告诉 agent 它原来的人设、记忆、技能和文件现在在哪里。

不转换的：mint 种子（`persona`）和旧的配置 role（`openclaw.json`、`config.yaml`、`models.json`、`settings.yaml`）。它们存的是设置，不是 agent 的数据；种子照常由 0g-harness 自己的 `HandleLegacy` 处理，模型由 owner 的设置文档决定。对话记录不是 iData：它留在旧容器的磁盘上，不迁移。

## 转换失败时

转换器先读完所有 role 和条目，再写任何东西。任何 role 或条目下载、解密失败，或者结果超出大小限制（一条记忆超过 64 MiB 的跟踪文件上限、legacy 技能超过单个技能条目的打包上限），启动就失败。这时什么都不提交，链上的旧 role 原样不动，下次启动再试。下载失败算临时错误（loader 会重试启动）。

## 平台其他部分

- attestor：`ATTESTOR_FRAMEWORKS` 只列 `0g-harness`，默认也是它；列了已下线的框架名会启动失败。operator 为记录在已下线框架上的 agent 新建容器时，用 0g-harness 的镜像（`shared/src/retired_frameworks.rs`）。
- SDK：`defaultIData` 绑定 0g-harness，deploy 拒绝绑定其他框架的 iData；每次新建都签 0g-harness 镜像，`framework` 参数已去掉。
- CLI：deploy 向导和 `reset` 不再问框架；reset 一个已下线框架上的 agent 时会提示这次会把它迁到 0g-harness。

## 移除

等所有链上都没有绑定已下线框架的 agent 后，删除 `sealed/internal/framework/harness/legacy`、`sealed/legacy_migration.go`、`attestor/crates/shared/src/retired_frameworks.rs`，以及所有 `LEGACY(framework-migration)` 标记（`git grep -n 'LEGACY(framework-migration)'`）。转换后的数据在 0g-harness 自己的 role 里，不受影响。
