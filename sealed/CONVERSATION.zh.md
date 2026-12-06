# 对话:一个 agent 一条时间线,以及什么能活下来

agent 的对话怎么保存:契约、存在哪里、`/clear` 和 `/compact`、边界。英文原版:
`CONVERSATION.md`。

## 1. 问题

agent 的对话必须活过**框架进程重启**,而重启很频繁:每次 settings 推送都是
Stop+Start(`manager.Reload`;0.2.1 之前的 0g-harness 上 `/think` 也是,从 0.2.1 起它只
设置单条消息的强度),崩溃走同一条路。只放在 harness 的进程内存里,对话每次都会丢;
让客户端重放它那份,等于让客户端替 harness 存它自己的状态,而且客户端没见过的东西
(工具内部过程)会丢。

所以 **harness 自己把对话持久化在容器里**,客户端零存储。

## 2. 不变量(契约)

约束每一个 adapter。

1. **对话活过进程重启,且归 HARNESS 所有**——不归 proxy(代理再实现一遍会话管理
   = 第二份有损真相源),不归客户端(它是窗口,不是仓库)。框架启动时,存在已
   持久化的对话就接上它。
2. **每个 agent 有一条默认对话;其他会话只属于 OWNER。**
   默认对话身份固定(`owner-chat`),在有状态的入口(chat/completions、Responses)后面。
   0g-harness 允许 owner 再开会话(`/v1/sessions`,照 zgh:新开、分叉另一个会话的记录、
   或恢复),每个 task(`/v1/tasks`)也各跑在自己的会话里;定时调度到点时也可以开新会话
   或新任务。
   这些会话不是隔离边界,也只给 owner 用:每个会话都是同一个 agent、同一个 owner,
   共用人设、skills、长期记忆、家目录和凭据——只有对话是各自的。一个驾驶座
   (CONFIG_SURFACE §8.1)覆盖全部会话。不是 owner 的调用方碰不到会话:回答他们的是
   服务和托管程序(MCP_SERVICES.zh.md)。0g-harness 的子 agent(owner 开关)跑在各自的
   session 里,但那不是 owner 会话:它们是一次性工作者,只在内存里,不落盘,客户端
   也找不到它们,工具只有读;查到的东西以通知的形式回到发起它的会话。
3. **存容器可写层的不追踪路径**——构造上不上链:在所有链上角色之外,watcher 任何
   一拍都提交不到、任何转让都带不走。由构造保证而非运行时校验:每个存储路径都是 adapter 里的编译期常量、保持在其角色树之外(`RoleSpec` 刻意不携带文件系统路径,平台层的通用校验根本不可表达)——adapter 的 `paths.go` 记录归类(`conversationPath`)。
4. **容器重建清空——这是设计。**`reset` 即"重新开始";该留的早已蒸馏进链上记忆
   角色(`memory/`、`memory-public/`)。对话是工作上下文,不是资产。
5. **`/clear`:不重建即清空。**owner 签名,settings 推送同一文法。开新对话,删文件。
   它温和的兄弟 **`/compact`** 保留对话:由 harness 自己的压缩把较早的历史换成
   摘要,不重启(§3,`framework.SessionCompactor`)。
6. **客户端零存储。**对话由 harness 保存,chat 请求它只读最新一条用户消息,所以重发
   改过的历史不会让对话倒回去(`FrameworkRoutes`)。要显示之前各轮的客户端从 agent
   读回(`/v1/sessions/{id}/messages`;CLI 进入 agent 时读回它正在聊的那个会话),
   或自留屏幕缓冲——UI,不是状态。
7. **存储有界。**不轮转它就只会涨;而磁盘有限、一个 runner 多 agent 共享,无界存储
   是真实撑盘风险,非理论。**必须项**,非"将来"。轮转在**打开时**(boot)执行——活的
   写入者手下不能改写存储——所以单次超长 boot 会涨到下次重启为止;settings 推送让重启
   足够高频,上限在实践中经常被执行。0g-harness 的规则见 §4。

## 3. 架构:通用 proxy,对话在 harness 里

对话住在 harness 里。共享 proxy 不持有 transcript,也永不按框架名分支:通往对话的每扇
门——`/v1/chat/completions`、`/v1/responses`、`/v1/sessions`——都是 harness 声明并自己
提供的路由(`internal/framework/harness/spawn.go` `FrameworkRoutes`),proxy 只转发
其中列出的 endpoint。sealed 通过两个可选能力接口操作对话,adapter 在自己的包里作答
(`internal/framework/harness/conversation.go`):

- **`framework.SessionClearer`** —— 清掉存储;`main.go` 在成功清除后重启进程
  (`manager.Reload`)。proxy 暴露一条 owner 签名的 `POST /_seal/clear`(tag
  `0GSealClear`,settings 推送文法,占座门控),CLI 有 `/clear`。签名过的 clear 在
  新鲜度窗口内可以被重放:它是幂等的,存储早已没了(`internal/proxy/clear.go`)。
  回答里会说明链上记忆没动。
- **`framework.SessionCompactor`** —— 按需运行 harness **自己的**压缩:较早的
  历史变成摘要,最新的一项原样保留,进程不重启。proxy 暴露一条 owner 签名的
  `POST /_seal/compact`(tag `0GSealCompact`,clear 同一文法,占座门控),CLI 有
  `/compact`。有两道 clear 不需要的闸:同一时间只跑一个压缩(第二个答 409);
  一个签名请求只接受一次——压缩要做一次或多次模型调用、不幂等,所以不同于 clear,它
  在新鲜度窗口内不能被重放(以签名的消息为键,换个写法或可塑变形的签名仍算同一
  请求)。harness 自己的"现在不行"(已有压缩在排队或在跑、会话在它手下变了)也答 409
  (`framework.ErrCompactRefused`),不算失败。压缩与请求解耦:连接断开不会中止它,
  它在自己的 15 分钟期限下运行(`internal/proxy/compact.go` 的 `compactTimeout`),
  结果写进日志。这一点有实际意义:长的摘要会比客户端等得更久——Node 的 fetch 等 300 秒
  没有回应就放弃——所以 CLI 把"没等到回应"报成"agent 可能仍在压缩——/startuplog
  能看到结果",而不是失败。adapter 调 harness 的 `POST /v1/compact`(`CompactSession`,
  最多等 14 分钟,比 harness 自己给一次压缩的 10 分钟上限长)。harness 对 `owner-chat`
  运行组合里的 `compactNow`,排在正在跑的轮次之后、等 agent 空闲,同一时间只挂一个;
  摘要由 harness 当前运行的模型来写,输出上限 16384,低于一轮的 32768——目录没给预算时
  用引擎自己的 8192(`CONFIG_SURFACE.zh.md` §3.2)。引擎认为没有可折叠的内容时它答
  "无可压缩"(200,不算失败);上次 `/compact` 之后还没聊过时也这样答,不调用模型。

压缩始终归 harness 自己;平台永不解析对话——`/compact` 只是触发它。

## 4. 0g-harness 的存储

sealed 交给 harness 一个路径,`SEAL_CONVERSATION_FILE` =
`/root/.dsh/owner-chat.session.jsonl`(`conversationPath`,`$DSH_HOME` 下一个不追踪的
子路径),harness 把它持久化的所有 owner 状态都放在这个名字上,或以 `<文件>.*` 放在
旁边(0g-harness `src/main.mjs`、`src/store/`):

- **持久化与恢复。** DSH 自己的会话持久化(它的 JSONL 后端)把 owner 的根会话——
  `owner-chat`、owner 的其他会话、任务、定时调度开的会话——存在 `<文件>.dsh/` 下,
  启动时从那里恢复 `owner-chat`(`src/store/owner-persistence.mjs`、
  `src/composition.mjs`)。子 agent 的会话只在进程内存里。旁边还有轮次记录(收件箱和
  活动,`<文件>.records.jsonl`)、会话索引(`<文件>.sessions.json`)和任务
  (`<文件>.tasks`)。
- **文件本身**存着 `owner-chat` 的一份 0g-harness 0.1 日志格式的检查点,让 0.1 的
  harness 仍能读这段对话;只有 0.1 日志、没有当前存储时,第一次启动会把它转换过来
  (`src/store/conversation-compat.mjs`)。
- **上限(不变量 7)。** 打开时,`<文件>.dsh/` 或文件本身达到 8 MiB
  (`SEAL_CONVERSATION_ROTATE_BYTES`)就把两者归档,对话重新开始,并记一行日志说明;
  每种原因只留最近一份归档。agent 选择留下的东西由链上记忆角色保存。
- **清除。** sealed 的 `ClearSession` 删掉文件以及旁边每个 `<文件>.*` 条目——会话存储、
  归档、轮次记录等等——然后重启 harness,所以收件箱、owner 的其他会话和任务列表也都
  清空。`$DSH_HOME` 归 agent 所有,所以这些条目是列目录找出来的,经 `internal/privsep`
  删除:不跟随链接,某个名字上的东西删的就是它本身(目录连同内容),agent 在那里放的
  条目没法让清除失败。

## 5. 刻意不做的

- **proxy 不存对话、共享代码里零框架知识**——proxy 不持有 transcript,不按框架名
  分支,只转发 harness 声明的门。
- **不上链**——工作上下文非资产;耐久知识走记忆角色,链上对话还会随转让交接
  (对私人聊天是错的)。
- **不做 `previous_response_id` 寻址,会话也不给 owner 以外的人**——不变量 2;会话用 `/v1/sessions` 上的 id 寻址。
- **平台不做压缩**——**模型上下文**由 harness 自己压,平台永不解析它的存储。`/compact`
  不改变这一点:它只是让 harness 现在就跑一次它自己的压缩。
- **不做跨机器同步**——存储随容器;客户端零持有。想显示回滚条的客户端从 agent 读回,
  或自留屏幕缓冲——UI,不是状态。

## 6. 测试

harness 的 `npm test` 在它锁定的 DSH 依赖树上覆盖这份存储:`test/persistence.test.mjs`
(只有 owner 会话进持久存储、打开时的上限、0.1 检查点往返、0.1 日志的转换)和
`test/regression/sessionstore_regression.mjs`(0.1 日志格式)。sealed 这边:
`internal/framework/harness/compact_test.go`、`internal/framework/harness/hardening_test.go`
(`ClearSession` 删什么,以及对话名字上是一个目录的情况)、`internal/proxy/clear_test.go`
和 `internal/proxy/compact_test.go`。
