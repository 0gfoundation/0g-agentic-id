# sealed Framework Adapter 接入契约

> English version: [FRAMEWORK_ADAPTER.md](FRAMEWORK_ADAPTER.md)。

这份文档是 `framework.Framework` adapter 接缝的契约:要把一个 agent 框架跑进
Sealed Sandbox,adapter 需要实现什么、sealed 会在框架进程周围提供什么,以及
哪些事情在 sealed 之外。sealed 运行一个 adapter——`0g-harness`
(`internal/framework/harness/`):平台自己的 harness,用 DeepSeek Harness(DSH)
的插件组合而成,由 sealed 作为框架进程运行。全文以它为参考实现;§14 讲它本身,
组合和能力档位见 `internal/framework/harness/README.zh.md`。

权威来源是代码:接口定义在
[`internal/framework/framework.go`](internal/framework/framework.go) 和
[`internal/framework/tasks.go`](internal/framework/tasks.go);
本文补充 Go doc 注释讲不透的语义、不变量和调用点。文档与代码冲突时以
代码为准——同时请提 issue。

前置阅读:[ARCHITECTURE.zh.md](ARCHITECTURE.zh.md) §1(启动序列)、
§4–5(双 snapshot + 进化管线)。本文假设你已经知道 iData、role、
watcher/uploader 循环是什么。

---

## 1. 分工

实现一个 adapter,你的框架就获得完整的 AgenticID 生命周期,而不用碰
任何加密或链上代码:

| sealed core 负责 | 你的 adapter 负责 |
|---|---|
| RA provisioning、保管 `agent_seal_priv` | iData role ↔ 你的磁盘布局之间的映射 |
| 链上读写(`intelligentDatasOf`、`update` 交易) | 拉起 / 停止你的框架进程 |
| 0g-storage 上传下载、AES-GCM + ECIES | 产出每个 role 的 canonical plaintext 字节 |
| `:8080` 反向代理 + `X-Agent-Proof` 签名 | 你的进程的健康探针 |
| agent 专用签名 socket(`/run/seal-sign.sock`) | 把运行时事实(sign socket 路径、public URL、链上身份)以你的框架消费 context 的方式交给 agent |
| 漂移检测(30s watcher)+ 整体替换式 `chain.Update` | 决定什么算 agent 状态(什么算运行时噪音) |
| 进程监工、重启退避、attestor 心跳 | owner 鉴权载荷(`AuthResponse`) |
| owner 的 settings 文档:在 `/provision` 取回、解析,并在每次 spawn 前对着实时模型目录重新 resolve | 把 resolve 好的文档放到**你的**框架读得到的地方(`RenderSettings`) |

adapter 永远看不到 `agent_seal_priv`,永远不直接上链,也不做任何加密。
它做的是在 **canonical plaintext 字节**(sealed 拿去 hash、加密、锚定
上链的东西)和 **你的框架自己的磁盘/内存状态** 之间的双向转换。

## 2. 接缝到底在哪

契约就是 `framework.Framework`(`internal/framework/framework.go`)。
sealed 的五个组件各自通过一个窄切面消费它:

| 消费方 | 调用的方法 | 时机 |
|---|---|---|
| bootstrap(`main.go`) | `Roles`、`Defaults`、`Restore`、`RestoreEntry`、`HandleLegacy`、`SeededSettings`(可选)、`EvolutionFor`(snapshot 播种) | Phase 3,一次性 |
| manager(`internal/manager`) | `Start`、`Stop`、`Liveness`、`Readiness`、`MonitorExit`;经 `StartParams.PreStart` 间接调 `RenderSettings` | Start 一次;探针每 5s;重启和 reload 时 Stop/Start;**PreStart 在上述每一次 spawn 之前** |
| watcher(`internal/watcher`) | `Roles`、`EvolutionFor` | 每 30s tick |
| uploader(`internal/uploader`) | `Roles`、`Defaults`、`EvolutionFor`、`LoadEntry` | 有漂移时,在 `Apply` 内 |
| proxy(`internal/proxy`) | `AuthResponse`;经 `main.go` 注册的 applier 再次调 `RenderSettings` | 每次验证通过的 `POST /_seal/auth`;每次被接受的 `POST /_seal/settings`(owner)和 `POST $SEAL_SIGN_SOCK/settings`(agent) |

### 2.1 哪些已经抽象,哪些在 sealed 之外

`manager`、`watcher`、`uploader`、`proxy`、`state`、`manifest`、
`dataplane`、`chain`、`platform` 只持有接口(或其窄子集)。`main` 包里有两个
文件点名 adapter:`main.go` 构造它(`harness.New()`,在 `privsep.Harden` 之前,
因为后者必须看到 adapter 声明的目录树),`legacy_migration.go` 转换在已下线
框架上铸造的 agent(LEGACY(framework-migration),§3)。

- **一次编译一个 adapter。** sealed 只编译 0g-harness 这一个 adapter。没有
  adapter 注册表,agent 的 iData 里也没有任何东西选择 adapter:在这个 sealed
  上启动的每个 agent 都由它解释。
- **框架相关行为** 走可选能力接口(§2.2),core type-assert 后优雅降级。
  服务暴露不在其中:它是 sealed 的平台能力——agent 通过
  `POST $SEAL_SIGN_SOCK/services` 注册服务,sealed 经 `/hello` 和 proxy 路由并
  签名;adapter 不声明任何 manifest。
- **镜像和它上面跑的东西。** `images/harness/Dockerfile` 构建镜像:base 加
  loader,既不带 sealed 程序也不带 harness 包。loader 运行信任合约名单上的
  sealed 程序,sealed 按哈希安装它要运行的 harness 包
  (`framework.LayeredRuntime`);两者都发布在 `artifacts` release 上
  ([LAYERS.zh.md](LAYERS.zh.md) §1、§5)。

- **owner 的配置从头到尾归 core,只剩最后一步归你。** attestor 把 owner 的
  settings 文档当不透明 blob 存着,并在 `/provision` 响应里下发——用 ECIES
  加密到跟 `agent_seal_priv` 同一个容器公钥
  (`internal/provision/provision.go`)。`internal/settings` 把它解析成
  `Doc`,`settings.Resolve` 再补上只有平台才知道的本次开机信息:endpoint、
  输出预算、这个模型吃不吃 reasoning bound(§5.5)。唯一留给框架的步骤是
  `RenderSettings`,因为只有你的 adapter 懂你框架的方言。这件事跟你的
  `Roles()` 毫无关系。

sealed 之外的:

1. **信任合约登记**:镜像哈希、sealed 程序和 harness 包各自对照信任合约中对应
   种类的名单检查([LAYERS.zh.md](LAYERS.zh.md) §2、§10):不在名单上的镜像拿不到
   agent 密钥,不在名单上的 sealed 程序或 harness 包不会运行。其中任何一个重新
   构建,都是一次新的登记。
2. **attestor 部署**:部署 API 是 WYSIWYS 的——客户端交付 agent 的**完整
   iData**(owner 签的就是上链的字节,attestor 不做任何合成)。默认 iData 只有
   `persona` 种子(§5.4),由客户端(SDK 的 `defaultIData()`、控制台的部署表单)
   构造。attestor 在部署行上记录框架:`ATTESTOR_FRAMEWORKS` 的第一项
   (`deploy_framework`,`attestor/crates/shared/src/i_data_validate.rs`)。
   LEGACY(framework-migration):带 `framework` 条目的 iData 只能带一条,且必须
   指向 attestor 提供的框架。

### 2.2 配套接口与可选能力接口

- **`manager.Adapter`** = `framework.Framework` + `MonitorExit(onExit
  func(err error))`。MonitorExit 必须在你 spawn 的进程退出时(从
  goroutine 里)恰好调用一次 `onExit`,参数是 `cmd.Wait` 的错误。
  manager 把 **非 nil 错误当 crash**(立即重启),把 **nil 只当提示**
  (交给 liveness 探针裁决——有些框架自重启时 fork-exec 出替身子进程
  后主进程以 0 退出,子进程继续持有端口;跟它抢会造成 crashloop)。
  `main.go` 以 `manager.Adapter` 持有 adapter,所以实践中 MonitorExit 是
  必选项。

可选能力接口(定义在 `framework.go` 和 `tasks.go`;core type-assert,
缺失时优雅降级)。0g-harness 实现了全部:

| 接口 | 方法 | 消费方 | 缺失时 |
|---|---|---|---|
| `SubprocessLogProvider` | `SubprocessLogPath()` | proxy `/log/agent` | 日志页报不可用 |
| `RouteProvider` | `FrameworkRoutes() []Route` | proxy:只转发声明过的前缀(最长前缀优先;设了 `Route.Endpoints` 的路由只转发列出的请求),从不签名,并在 `/hello` 里按 `Kind` 列出(§11 第 11 步) | 所有框架路径都 404——没有"全部转发"的兜底 |
| `LegacySettingsSeeder` | `SeededSettings()`、`SeedFromLegacy(role, read)` | bootstrap,紧跟 C 轮之后,且仅当已存的 settings 文档没有 model 时。同一容器再次启动时 C 轮不调 `HandleLegacy`,由 `SeedFromLegacy` 只找回 pin,不动磁盘 | pin 只存在于 `Roles()` 之外某条链上条目里的 agent 拿不回 pin(§5.5) |
| `SessionClearer` | `ClearSession(ctx)` | `POST /_seal/clear`(owner 签名)+ CLI `/clear`,随后进程重启 | 该路由答 501——历史在客户端侧,服务端无可清 |
| `SessionCompactor` | `CompactSession(ctx) (note string, err error)` | `POST /_seal/compact`(owner 签名、同一时间只跑一个、拒绝重放)+ CLI `/compact`:立刻运行框架**自己的**压缩,不重启;note 展示给 owner。框架暂时拒绝(忙、会话已变)时包装 `framework.ErrCompactRefused`——owner 收到可重试的 409,而不是失败;已安装的框架版本缺少你的 adapter 用来触发压缩的东西时,包装 `framework.ErrCompactUnsupported`——答 501,和没实现这个接口一样 | 该路由答 501——无法从外部让该框架压缩 |
| `Preparer` | `Prepared(ctx) error` | bootstrap,`Start` 之后:它返回 nil 才上报"运行中"(§6)。已安装的框架版本说不出来时返回 `framework.ErrNoReadySignal` | `Start` 之后固定等 5 秒 |
| `UncommittedKeeper` | `KeepsUncommitted(role) bool` | bootstrap A 轮:同一容器再次启动时,只要链上是这个容器读过或交过的版本(`synced.go`),列出的 role 就保持盘上的样子,也不去存储里读;随后 watcher 提交 agent 改过的。只列 agent 自己写的内容,不列平台自有的状态 | 每次启动都用链上版本覆盖盘上内容 |
| `BearerTranslator` | `TranslateBearer(token) (frameworkToken string, ok bool)` | proxy,在 `Auth` 为 `bearer` 的路由上:只转发带 owner token 的请求,并把它换成框架自己的 token,框架看不到 owner 的 token。`AuthResponse` 这时交给 owner 的是 owner 的 token,不是框架的 | `AuthResponse` 返回的 token 原样转发 |
| `PlaintextCommitter` | `CommitsPlaintext() bool` | uploader:上传的每个条目都在 `dataDescription` 里带一个对明文的加盐 sha256 承诺(`LAYERS.zh.md` §7.1) | 没有承诺 |
| `ServiceFieldLimiter` | `ServiceFieldLimits() (description, inputExample int)` | proxy,注册服务时:描述或输入示例超长(按字节)就拒绝 | 不限长度 |
| `SigningRules` | `AppliesSigningRules() bool` | 签名 socket:拒签发往 AgenticID `update` / `updateAt` 的交易(drift watcher 的通道),并把每个签名和拒绝记下来给 owner(`GET /_seal/signatures`)。同时设置 `RuntimeSnapshot.SigningRules`,让 agent 文档写明 | socket 在三种格式内照签,不做记录;`/_seal/signatures` 返回 404 |
| `RuntimeTools` | `ServesRuntimeTools() bool` | 签名 socket 和交出 socket:`POST /mcp` 把它们的端点(以及凭据 socket 的端点)作为 MCP 工具提供,由你的框架从 `tools/list` 注册、用 `tools/call` 回调。同时设置 `RuntimeSnapshot.SealTools`,让 agent 文档列出它们。0g-harness 用它的 `seal-tools` 插件注册 | `/mcp` 返回 404 |
| `LayeredRuntime` | `UseHarness(hash, dir)`、`HarnessHash()`、`InferenceTarget()` | bootstrap 和 `layered.go`:`Start` 运行哪个 harness 包(镜像不带包,没设定时 `Start` 失败)、按版本规则换包,以及 serve-proof v2(`LAYERS.zh.md` §5、§7) | 运行镜像安装的框架;serve-proof 仍是 v1 |
| `TaskRunner` | `TaskHome()`、`CreateTask(ctx, spec)`、`Task(ctx, id)`、`ArchiveTask(ctx, id)` | upstream 合并(`internal/merge`,`POST /_seal/merge`):合并作为你的框架的一个后台 task 运行,工作区在 `TaskHome()` 之下,一直读到 done、failed 或 archived。0g-harness 经它的 `/v1/tasks` 运行 | `/_seal/merge` 答 400;agent 无法合并它的 upstream |
| `EntryRemover` | `RemoveEntry(ctx, role, path)` | upstream 合并的应用一步:合并要删的单元——按路径删一个 manifest 条目,或把 leaf role 恢复成默认值(path 为 `""`)。与 `TaskRunner` 一起才有用 | 不能合并(与没有 `TaskRunner` 相同) |
| `BusyReporter` | `Busy(ctx) (bool, error)` | upstream 合并,在为采用合并后的人设而重启框架之前:框架正在干活(或说不清)就不重启,并告诉 owner 改动在下次重启时生效 | 合并不问就重启框架 |

实现了哪个就写哪个的编译期断言(`var _ framework.SigningRules = (*Adapter)(nil)`)——可选接口
悄悄没实现 = 功能悄悄关闭。

**`Version(ctx)`** 在接口里,但生产代码中 **没有调用方**。按静态读取实现即可
(§5.1)。

## 3. Role 与 Shape

一个 **role** 就是链上的一条 iData:agent 持久状态中由你端到端负责的
一个命名切片。`Roles()` 用 `RoleSpec{Name, Shape}` 声明你的 role 集。

两种 Shape(`framework.Shape`):

- **`Leaf`** ——该 role 链上 iData 指向一个加密 blob,其 plaintext
  就是 role 的 canonical 字节本身(比如 0g-harness 的 `APPEND_SYSTEM.md`)。
- **`DirectoryManifest`** ——iData 指向一份加密的 *manifest*(见
  §4),manifest 的每个条目各自指向独立的加密内容 blob。目录形态或
  体积大的东西走这条:换来按条目增量上传(没变的 5MB skill 永远不会
  重传)。

约定与规则:

- **命名**:manifest role 以 `/` 结尾,leaf 不带斜杠
  (`skills/` vs `APPEND_SYSTEM.md`)。只是信息性约定——
  `Shape` 才是权威——但请遵守;工具链会读 role 名。
- **不要为你框架的配置文件声明 role。** 把一个派生产物锚在链上,等于把 mint
  时的副本还给一个配置早就变过的 agent,mint 之后发布的修复就会止步于那份
  副本。每次 spawn 从 owner 的 settings 文档渲染配置,同一个修复就能在下一次
  Start 到达每个 agent(§5.5)。0g-harness 声明 `APPEND_SYSTEM.md`、`skills/`、
  `memory/` 和 `memory-public/`(§14),它的设置以进程环境变量而不是文件的形式
  交给 harness。
- **协议不保留任何 role。** 带 `framework` 条目铸造的 agent,链上一直带着这条,
  直到它下一次提交。启动时它是未声明的 role,所以会交给 `HandleLegacy`,
  0g-harness 记日志并忽略它。下一次提交不包含它:uploader 按 `Roles()` 重建
  条目表,合约的 `update` 整体替换整张表(和 `persona` 种子一样,§5.4)。从不提交
  的 agent 会一直带着这条,每次启动都被忽略。
  LEGACY(framework-migration):C 轮一开始,`convertRetiredFramework`
  (`sealed/legacy_migration.go`)读取这条的 `name`。没有、`0g-harness` 或它的
  旧名 `dsh`:无需转换。`openclaw`、`hermes` 或 `prime-agent`:在这次启动时转换
  agent 的 role(`internal/framework/harness/legacy`、
  `docs/framework-migration.zh.md`),转换后的第一次提交不包含 `framework`
  条目。其他任何名字,或解析不了的条目:启动中止,因为 0g-harness 读不了那个
  agent 的数据。
- **没有必填 role。** `RoleSpec` 有意不设 `Required` 字段:sealed 把
  所有 role 都当可选,链上缺谁就用 `Defaults(role)` 顶上。"mint 时
  owner 必须提供什么"由 attestor 强制,不归 sealed。
- **链上重复 role 是硬失败。** 两条 iData 带同一个 role 时 bootstrap
  拒绝启动——身份会变成未定义。
- **未知 role 不报错。** `Restore` 遇到不认识的 role 应记日志并返回
  nil(未声明 role 的真正去处见 §5.4 `HandleLegacy`)。

### 3.1 `Defaults` 与"链上缺席"不变量

`Defaults(role)` 返回 canonical 的 **空** plaintext:manifest role 是
空 manifest(`{"schema_version":1,"kind":"directory_manifest","entries":[]}`),
leaf 是你的自然零值(没有有意义默认值的返回 nil,比如 0g-harness 的
`APPEND_SYSTEM.md`)。

uploader 用它维持一条双向不变量:

> **plaintext == Defaults(role) ⟺ 该 role 在链上没有 iData 条目。**

每次 `Apply`,当前 plaintext 的 hash 等于 `sha256(Defaults(role))` 的
role 会被 *排除* 在整体替换式 `update` 交易之外——于是"恢复默认"等于
链上条目消失,全默认状态的新 agent 链上足迹最小。(合约不收空列表:所有
role 都是默认值时,第一个目录型 role 带着默认内容留在链上。)因此你的 `Defaults`
必须永远字节稳定(它是按 sha256 比较的),且 `Restore(role, nil)` 落
出的磁盘状态经 `EvolutionFor` 必须精确回到这份默认字节——否则每次开机
都是 phantom drift,白白往链上写。

## 4. Manifest 格式(DirectoryManifest role)

定义在 `internal/manifest`。plaintext 是确定性 JSON:

```json
{
  "schema_version": 1,
  "kind": "directory_manifest",
  "entries": [
    {
      "path": "MEMORY.md",
      "kind": "file",
      "content_hash": "0x<plaintext 的 sha256>",
      "size": 1234,
      "storage_ptr": {"root_hash": "0x…", "size": 1290}
    },
    {
      "path": "my-skill/",
      "kind": "dir",
      "content_hash": "0x<确定性 tar.gz 的 sha256>",
      "size": 51200,
      "storage_ptr": {"root_hash": "0x…", "size": 51260}
    }
  ]
}
```

- 条目 **按 `path` 排序**;marshal 字段顺序稳定。相同磁盘状态必须
  产出相同字节——watcher 的 sha256 比较全靠这个。
- `kind: "file"` → 条目 blob 的 plaintext 是文件原始字节。
  `kind: "dir"`(path 以 `/` 结尾)→ blob 是子树的 **确定性 tar.gz**
  (`manifest.PackDir`:排序遍历、时间戳/属主清零)。绝不要 shell 出
  去跑 `tar czf`。
- 所有条目 blob 共用父 role 的 `data_key` 和 indexer;没有按条目的
  加密或 indexer 覆写。

**两态 plaintext——第一号 phantom-drift 陷阱。**
`EvolutionFor` 必须输出 **empty-ptr 形态**:所有 `storage_ptr` 清零。
uploader 负责填指针(`content_hash` 没变的条目复用旧指针),填好的
**filled-ptr 形态** 才是被加密、锚定上链的东西。下次开机链上还回来的
是 filled-ptr 字节;sealed 会先跑 `manifest.StripStoragePtrs` 再 hash,
让 `chainSnapshot` 播种 empty-ptr 的 hash。如果你的 adapter 在任何
地方 hash 或输出 filled 形态,每次重启都会看起来在漂移,整个 role
全量重传。

## 5. 逐方法契约

按管线阶段分组。"调用方"对应 §2 的表。

### 5.1 身份:`Name`、`Version`

`Name()` 是静态 adapter id(`0g-harness`),即 `ATTESTOR_FRAMEWORKS` 提供的
框架名(§11 第 8 步)。`Version(ctx)` 是对已安装版本的 best-effort 探测:静态
读取(一个 `package.json`、checkout 里的版本文件),绝不运行框架 CLI,因为
sealed 以 root 运行而 root 不运行任何框架 CLI(§11 第 7 步)。它没有生产调用方
(§2.2);0g-harness 返回它版本清单的最后一项(`whitelistMax()`)。

### 5.2 恢复方向:`Restore`、`RestoreEntry`

`Restore(ctx, role, plaintext)` 把一个 role 的 plaintext 落到你的
磁盘/内存。要求:

- **跨 role 满足交换律 + 单 role 幂等。** 每个 role 必须拥有互不相交
  的磁盘切片;同一组 Restore 调用任意排列产出相同终态,重放相同字节
  是 no-op。bootstrap 的三轮顺序(§6)依赖这条。
- `plaintext == nil` 意为"链上无此条目":应用 `Defaults`。
- manifest role 的 `Restore` 收到的是(filled-ptr)manifest 字节,
  应解析/记录,但 **绝不自己去取条目 blob** ——调用方负责逐条目下载
  + 解密,再喂给 `RestoreEntry(ctx, role, path, plaintext)`(file
  条目给文件字节,dir 条目给待解包的 `PackDir` tar.gz)。
- Restore 跑在 `Start` **之前** ——你的框架进程还没起来。别在这里调
  框架的 API;直接写文件。

### 5.3 进化方向:`EvolutionFor`、`LoadEntry`

`EvolutionFor(ctx, role)` 读取当前磁盘/内存状态,返回该 role 的
canonical plaintext。它在 **每个 30s watcher tick 对每个声明的 role**
各调一次,外加 bootstrap 时两次基线播种。硬性要求:

- **确定性**:相同状态 ⇒ 相同字节(字段顺序稳定、条目排序、manifest
  用 empty-ptr)。
- **round-trip 稳定**:`Restore(x)` 之后的 `EvolutionFor` 必须复现
  `x`(leaf)/ `StripStoragePtrs(x)`(manifest)。你的运行时 *注入*
  进被追踪文件的任何内容都必须在这里剥掉,这样单个沙箱的事实永远不会漏进
  链上身份。更好的做法:什么都不注入被追踪文件(§13 第 2 条)——0g-harness
  从不这样做,所以它没有东西要剥。
- **过滤运行时噪音。** 如果你的框架会往被追踪文件里写非身份键(日志、
  会话缓存、向导标记),对身份键用 **allowlist** 而不是 denylist——
  框架未来版本会加你没预料到的键,denylist 下每个新键都是一次
  phantom drift。这条只适用于"本身就是按键过滤的文件"的**被追踪
  role**;你框架自己的配置文件根本不是 role(§3、§5.5),那边没有东西
  需要过滤。
- **要便宜。** 每个 role 每 30s 跑一次;重探测的活要缓存或摊销。
- 不认识的 role 返回 `framework.ErrUnsupportedDim`(调用方会跳过,
  不会失败)。

`LoadEntry(ctx, role, path)` 是 `RestoreEntry` 的按条目逆操作:
uploader 对每个 `content_hash` 变化的 manifest 条目调它,拿 plaintext
去加密 + 上传。它返回的字节 hash 必须精确等于你 `EvolutionFor`
manifest 里给该 path 声明的 `content_hash`(同样的剥除逻辑),否则
上传会打转。

### 5.4 种子摄入:`HandleLegacy` 与 `persona` role

链上 iData 条目的 role **不在** `Roles()` 里时,bootstrap 对每条各调
一次 `HandleLegacy(ctx, role, plaintext)`。它在所有声明 role 的
Restore **之后** 运行,所以摄入能可靠覆盖默认值。必须幂等;不认识的
role 必须记日志并忽略(返回 nil),绝不报错——链上可能带实验性
role,为它拒绝启动比部分迁移更糟。

**`persona` 是协议级种子 role,摄入它是强制契约。** attestor 框架
无关且什么都不合成(WYSIWYS——owner 签什么就铸什么);由部署客户端
(SDK `defaultIData()`、控制台表单)构造这一条中性种子——

```json
{"system_prompt": "You are <name>. <description>\n",
 "inference": {"provider": "0g-compute", "model": "0gm-1.0-35b-a3b"}}
```

——attestor 从不书写任何框架的配置 schema。**`system_prompt` 那一半**的翻译是
你的 adapter 的职责:映射到你自己的路径驱动产物上(0g-harness →
`APPEND_SYSTEM.md`)。忽略 `persona` 的 adapter 会把 owner 在 mint 时写的
prompt 静默丢掉。

**`inference` 那一半不归你持久化。** 推理 pin 的归宿是 owner 的 settings
文档(§5.5),`RenderSettings` 会在每次 spawn 前从它重建框架配置,所以摄入写
下去的东西过一会就被覆盖。留一份副本只会制造第二个真相源,而且恰恰在文档为空
的那些开机上,陈旧的那份会赢。0g-harness 把种子里的 pin 交给平台
(`seedFromPersona`,经 `LegacySettingsSeeder`),`main.go` 只在已存文档没有
model 时才用它(§5.5);什么都不写盘。框架无法兑现种子的某部分时,记日志、
保留自己的默认值,不要写下框架解析不了的配置。

注意不对称性:被摄入的 role 是只读输入。uploader 会把 `Roles()` 之外
的链上条目从下一次整体替换 `update` 里丢掉,所以 `persona` 首次开机
被消费、首次漂移提交后从链上消失,留下路径驱动的 role 作为持久形态。

### 5.5 设置:`RenderSettings`

`RenderSettings(ctx, s settings.Resolved) error` 把 owner 的配置放到**这个**
框架读得到的地方——对 0g-harness 来说是 harness 进程的环境变量
(`harness/settings.go` 的 `settingsEnv`);它不渲染任何文件。这是整条配置
通道里唯一没法共享的一步,因为只有你的 adapter 懂你框架的方言。

**你拿到的东西。** `settings.Resolved` = owner 的文档 + 平台为本次开机算出来
的部分;算出来的那一半从不持久化,因为存下来的副本会过期,然后跟算出来的值
打架(`settings/settings.go` 包注释)。

| 字段 | 是什么 |
|---|---|
| `s.Provider`、`s.Model`、`s.Thinking` | **owner** 选的 |
| `s.Others`(`json.RawMessage`) | owner 的不透明 per-framework overlay(文档里的 `others`);平台不解析、不校验,也不保证它跨框架升级还能用 |
| `s.Facts`(`inference.ModelFacts`) | 这个模型本身为真的事实,与谁来服务无关:context window、输出预算、吃不吃 `reasoning_effort`,以及 `CatalogSourced` |
| `s.Endpoint`(`*inference.Endpoint`) | **只有**平台亲自路由这个模型时才非 nil;框架内置 provider 自带 wiring,这里是 nil |
| `s.APIKey` | 本次开机的模型 key:凭据集里 owner 为这个 provider 设的 key(`cred <agent> set model`),没有则是 create/reset 时交来的 key(`modelkey.go`);不属于文档,也从不持久化 |

provider 定义取自签名平台注册表，`internal/inference/providers.json` 是内置初始值。运行时通过
`ResolveForRegistry` 渲染，必须先处理其错误，再改动配置；不允许给另一家 managed
provider 回退到 compute 的 endpoint 或 key。见
[provider 扩展及镜像上线](../sdk/typescript/PROVIDERS.zh.md)。

Facts/Endpoint 这个拆分是承重的:`Facts` 对每个 provider 都适用,只有
`Endpoint` 以"是否平台路由"为门,所以原生 provider 照样拿得到 reasoning
bound。把 bound 挂在"provider 是否由平台路由"上的渲染,会让一个"永远在思考"的
模型在原生 provider 上无界推理(`TestRenderSettings_NativeProviderStillGetsTheEffortBound`)。

三个 accessor 封装了你不该自己重造的 gating:

- `s.Effort() (level string, decided bool)` —— **三种结果,合并任意两种都是
  线上 bug。** `("high", true)`:照这个级别写。`("", true)`:**清掉**任何级别,
  因为目录说这个模型拒收 `reasoning_effort`,发过去是硬 400。`("", false)`:
  **原样别动**——目录不可达或没收录,平台什么都不知道。把"不知道"折进"清掉",
  意味着一次目录故障的开机就会把 bound 从一个"永远在思考"的模型上剥掉,它随后
  无界推理、永远写不出回复:glm-5.3 实测 10 分钟 23k 字符推理、零可见输出、
  流被上游掐断。
- `s.PersistableMaxTokens() int` —— 返回 0 表示"什么都别写"。只要 facts 不是
  目录来源就返回 0,因为目录故障期间写进磁盘的启发式 8192 从此看起来像手工设定,
  会把推理模型"思考 + 回复"共享的预算长期饿死(agent 404 实测:三个约 6 分钟的
  回合,`textLen=0`)。
- `s.RequestMaxTokens() int` —— 配置成框架每次请求的 `max_tokens` 的预算:即
  `PersistableMaxTokens()` 封顶到 `settings.RequestOutputCeiling`(32768),同样以 0
  表示"什么都别写"。凡是每次请求都会发出去的东西,用它,别用目录原值:目录的
  `max_completion_tokens` 是能力上限,凡是服务端按"prompt + 预算"对照上下文窗口
  做检查的地方,它都可能占掉窗口的大半(见 `CONFIG_SURFACE.zh.md` §3.2)。0 有两种
  含义,靠 `s.Facts.CatalogSourced` 区分:目录没连上——和 `Effort()` 的
  `("", false)` 一样,是"不知道",不是"清掉"——或者目录回答了、但这个模型没有预算,
  那就没有什么要保留的。**原地编辑**文件的 render 还须删掉它为别的模型写下的预算,
  否则换到输出上限更低的模型后每个请求都会失败。0g-harness 每次 spawn 都从零
  构建环境变量,所以没有更早的预算需要保留或删除(`settingsEnv`)。

#### 规则一 —— 幂等

同样的 `Resolved` 进来,同样的字节出去。接口给的理由是漂移哈希
(`framework.go` 的 `RenderSettings`):watcher 对每个被追踪 role 的 canonical
plaintext 做哈希,渲染若落在其中且不确定,每个 30s tick 都会报一次漂移。

0g-harness 渲染的是环境变量而不是文件,所以它渲染的东西都不在被追踪路径里;它
照样是幂等的(`settingsEnv` 把变量收进一个 map、排序后输出;
`TestRenderSettings_Idempotent`)。渲染每次 spawn 都跑,字节逐次开机都变的输出
谁也没法推理——目录故障的开机也一样,因为"把事实顺延下来"本身也必须是不动点。

#### 规则二 —— 平台的值赢,而让它赢的是顺序

先套用 `s.Others`,**然后**把平台自有的键写在它上面:endpoint wiring、
effort bound、输出预算,以及任何凭据或 per-boot token。

**是顺序、不是排除清单**,拦住 overlay 关掉平台的保护——比如钉死一个过期的
base URL,或者关掉 `Effort()` 三态特意要守住的 reasoning bound。排除清单得一个
键一个键地维护,而它悄悄漏掉的那个键,永远是下一个被加进来的。0g-harness 在自己
的合并处写明了这点:那里的顺序只是双保险——`parseKnobs` 只读它认识的键、每个键
落在固定的变量名下——但当有人加一个新 knob 时,是这个顺序而不是某份清单让它继续
成立(`harness/settings.go` 的 `settingsEnv`;
`TestRenderSettings_OverlayAppliedButPlatformWins`)。

上面的 gating 推出来的一条推论:**平台并不真的知道的值就不写,也不去擦掉已有的
值。** 只有 `CatalogSourced` 时才用 `Facts` 写平台键;否则原地编辑文件的
render 把上一份条目的值顺延下来,从来没知道过的就干脆不写,让你的框架用它自己的
默认值,而不是用一个 sealed 编出来、看上去像手工设定的数字。0g-harness 只在预算
来自目录时写 `SEAL_MODEL_MAX_TOKENS`,只在级别已决时写 `SEAL_MODEL_EFFORT`,
否则两者都不设(`settingsEnv`)。

拥有这些字节还有一个后果:**pin 要从你渲染出来的东西里读回,而不是从你写出去的
某个文件里读。** 0g-harness 的 `Start` 从 `RenderSettings` 存下的结果取
provider 和 model,没渲染过就拒绝启动(`TestStart_WithoutRenderSettingsFails`);
从文件读回 pin,等于让 agent 改一下文件就能重定向推理。

#### 三样东西绝不能从 owner 的 overlay 里来

1. **平台在渲染*之后*才写的 per-boot 凭据。** 顺序保护不了渲染自己不写的键:
   后续某次渲染如果把 owner 给这个键的值合进来,结果是它覆盖掉活着的凭据,而
   不是被覆盖。这种键要从 overlay 里丢掉,并在日志里说明。0g-harness 只读它认识
   的 knob(`harnessKnobs`、`parseKnobs`),所以 overlay 的任何值都碰不到
   `Start` 铸出来的 bearer token(`SEAL_BRIDGE_TOKEN`)或任何别的平台变量。
2. **推理凭据。** 平台每次渲染都从 `s.APIKey` 供给它,本次开机没有 key 时就
   什么都不供给,所以一次切换 provider 的开机绝不会把上一个 provider 的 key
   交给新的 provider。0g-harness 不把 key 放进渲染出的环境变量
   (`TestRenderSettings_KeyIsNotInTheRenderedEnv`);`Start` 从 resolve 好的
   文档里取它(§13 第 3 条)。
3. **平台自己拥有的那条路由的 provider 块。** 平台路由模型的 endpoint wiring
   每次渲染都由平台写,平台的修复因此落在平台自己的条目里;一条对准同一路由的
   overlay 条目永远收不到这些修复。owner 自己声明的 provider 是正当的,不去碰。
   0g-harness 只从 `s.Endpoint` 写 `SEAL_MODEL_BASE_URL` 和 `SEAL_MODEL_API`,
   写在 knob 之后,`Start` 再把 harness 指向 sealed 的推理路由(§12)。

#### 它从哪里被调用

- **`manager.StartParams.PreStart`,在每一次 spawn 之前** —— 首次 Start、
  `manager.Reload`、以及每一次 crash-restart 尝试。`manager.preStart` 是三条路径
  共用的唯一调用点,"这样以后加路径的人不可能漏掉它"
  (`internal/manager/manager.go`)。`PreStart` 报错会像 `Start` 报错一样中止这次
  启动。`main.go` 把钩子指向 `renderSettings(ctx, live.get())`:它选出模型 key
  (`modelkey.go`),用 `settings.ResolveForRegistry` resolve 文档,再调
  `adapter.RenderSettings`,所以 endpoint、预算、reasoning 标志每次都来自实时
  目录。

  它是钩子而不是 `RuntimeContext` 上的一个字段,是因为那个结构在首次 Start 时
  被捕获、之后每次重启原样重放:装在里面的东西就被冻在容器这一辈子里,运行期
  改的配置会被下一次重启退回(§7)。每次启动都重渲染还顺带让配置自愈:这些字节
  归平台所有,agent 弄坏了就重建,而不是把 agent 卡在起不来的状态。
- **`POST /_seal/settings`(owner)。** owner 签名,而且 POST 的签名额外绑定到
  body 的 sha256——没有这一层,签名只证明"谁在调用",任何能在传输中改请求的人
  都能保着一个有效签名换掉文档(`proxy/settings.go`)。`main.go` 先换掉在用的
  文档,再渲染,再 reload;**渲染失败会把这次替换回滚**,所以一份渲染不出来的
  文档永远不会变成下一次 crash-restart 会捡起来的那份。
- **`POST $SEAL_SIGN_SOCK/settings`(agent)。** 只能从容器内 0600 的 unix socket
  到达,所以不涉及签名——socket 本身就是凭据,跟它已经在发 agentSeal 签名的依据
  同一条。同样的校验、同样的渲染、同样的 reload,但**什么都不持久化**:改动只活
  这个容器一辈子,下次重启回到 owner 的文档。正是这个不对称让"把这个杠杆交给
  agent"变得安全,也意味着 agent 没法把自己配成一个起不来的状态。渲染报错时
  `main.go` 立刻把 owner 的文档重渲染一遍,免得一次被拒的 agent 尝试把框架留在
  半套配置上。

三条路径里有两条跑在进程还不存在、或正在被替换的时刻,所以**不要对 owner 或
agent 写的任何东西报错**。PreStart 路径上的错误不是"一次被拒的推送",而是一个
起不来的 agent——而且会一直起不来,因为造成它的那份文档正是 attestor 存着的那份。
0g-harness 把 overlay 里每一个畸形值退回出厂默认并记日志,超范围、类型不对、整个不是
对象,一个策略处理到底(`harness/settings.go` 的 `parseKnobs`;
`TestRenderSettings_BadOverlayValuesNeverFailTheRender`),它的 `RenderSettings`
根本不返回错误:pin 由 `Start` 检查。硬错误留给**平台**自己搞错的情况。

#### 从链上回收 pin:`framework.LegacySettingsSeeder`

有些 agent 的模型 pin 只存在于 `Roles()` 之外的某条链上条目里:`persona` 种子
的 `inference` 那一半(§5.4),或者对 0g-harness 来说,一条以 DSH settings 文件
形状存着 pin 的 `settings.yaml` 条目。bootstrap 在 C 轮把这种条目交给
`HandleLegacy`,而可选的 `SeededSettings() (settings.Doc, bool)` 就是 adapter
把回收到的东西交还给平台的方式。之前启动时已经收过这条条目的容器不会再收一次,否则
mint 时的 persona 会盖掉 agent 现在的;那里由 `SeedFromLegacy(role, read)` 只找回 pin。
`main.go` **只在**已存文档没有 model 时才问 `SeededSettings`,
所以真正的 owner 文档永远压过回收来的那份;拿到后用 `report.SeedSettings` 持久化
(`startAgent` 的 owner settings 一步)。

时机就是全部意义所在。uploader 按 `Roles()` 重建链上条目表并整体替换提交,所以
第一次提交就会丢掉这条未声明的条目。如果那之前 pin 没被读出来并持久化,它就
没了——而 0g-harness 的 `Start` 没有 pin 就拒绝运行
(`TestStart_WithoutAPinFails`)。

`report.SeedSettings` 用 agentSeal 而不是 owner key 签名,因为开机时没有 owner
在场。所以 attestor 把它当作严格弱于 owner 写入的东西:**只做 seed**,行上已经
有 settings 就拒绝(`POST /settings/seed`)。容器可以找回一份丢失的文档;它绝不
能改动 owner 亲自写下的那份。这个调用是 best-effort ——失败只记日志,agent 无论
如何跑在回收到的 pin 上,下次开机再试。

0g-harness 给它的两个来源排了序:不管 C 轮以什么顺序遇到它们,`settings.yaml`
条目都压过 mint 种子,因为种子冻结在 mint 时,而这条条目存着之后的 pin
(`harness/settings.go` 的 `stashSeededPin`)。你的框架的 agent 可能在 settings
文档之外把 pin 带在链上时,就实现这个接口。

### 5.6 进程生命周期:`Start`、`Stop`、`Liveness`、`Readiness`、`MonitorExit`

`Start(ctx, rt RuntimeContext) (StartResult, error)` 基于之前 Restore
好的状态拉起你的框架,返回 `StartResult{Upstream, PID}`,其中
`Upstream` 是 proxy 要转发的 localhost 明文 HTTP 地址(0g-harness:
`http://127.0.0.1:8794`)。契约要点:

- **上游真正开始接受连接后才返回**(轮询端口,带超时——0g-harness 给 180s,
  `startTimeout`,因为它首次启动要组出整棵插件树并完成第一次模型解析)。*首次*
  Start 返回错误被当作致命配置问题:不重试。在 `LayeredRuntime` 下,首次 Start
  的错误包装了 `framework.ErrHarnessDidNotStart` 时,这次启动把该包记为失败并
  启动下一个版本(`layered.go` 的 `startFirst`;LAYERS.zh.md §5.3)。
- 监工每次 **重启** 和 `manager.Reload` 都会再调 Start,重放同一份
  `RuntimeContext`。昂贵/一次性的工作(安装、token 生成)要用"首次
  启动"标记挡住,且重启时绝不覆盖 agent 的自我修改——平台原则是
  sealed 只负责让 agent 活着,不干涉 agent 对自己做过的事。0g-harness 用
  `initialized`:重启沿用它的 token,从不改写 agent 状态。
- 框架凭据(chat bearer token)**留在 adapter 私有状态里** ——只通过
  `AuthResponse` 暴露。

`Stop(ctx, gracefulTimeout)`:给进程发信号(0g-harness 发 SIGINT),等到超时,
SIGKILL。还要清扫你的框架可能 fork-exec 出的孤儿子进程(残留子进程占着上游
端口会让下一次 Start 失败)。

`Liveness` / `Readiness`:便宜的探针,manager 每 5s 调用。Liveness 失败触发
重启序列(退避 1s→60s,默认 5 次,然后 `PhaseFailed` + 向 attestor 报 error)。
Readiness 决定 `/hello` 和 proxy 是否回 503;如果你的框架没有预热阶段,可以和
Liveness 用同一个检查。0g-harness 的 Liveness 拨它的端口,Readiness 问它
loopback 上的 `/healthz`,因为首次组合和模型解析可能比端口打开晚。

`MonitorExit`:见 §2.2。

### 5.7 Owner 鉴权:`AuthResponse`

`/_seal/auth` 的完整验证由 proxy 负责(owner 用 EIP-191 签
`0GSealAuth:0x<sealId>:<ts>:<audience>`,audience 是 agent 自己的 public URL;
proxy 校验恢复出的地址 == 链上 owner,或是列出了 `session` 的委托记录的持有者
(`ARCHITECTURE.zh.md` §7),±300s 时间窗),验证通过才调
`AuthResponse(ctx)`。你返回一个可 JSON
编码的载荷,授予已验证的 owner 控制面访问权——0g-harness 返回
`{"token": …}`,即 owner 的 bearer token,proxy 在 `bearer` 路由上把它换成
harness 自己的(`BearerTranslator`)。Start 还没准备好凭据时返回错误(proxy
会转成 503)。绝不要在这里自己做鉴权;调用方已经做完了。

## 6. 生命周期时间线(每个方法何时被调)

```
开机(main.go Phase 3):
  Roles()                              枚举 + 去重检查(重复 role ⇒ 硬失败)
  A 轮  每个链上存在的声明 role:
    (KeepsUncommitted(role) 且链上是这个容器读过或交过的版本,
     或者盘上和链上一样 ⇒ 盘上不动,有差别的由 watcher 提交;否则:)
    Restore(role, chainPlaintext)
    RestoreEntry(role, path, pt)…      manifest 子条目,由 sealed 下载解密
    SeedChainSnapshot(sha256(剥指针后的 plaintext))
  B 轮  每个链上缺席的声明 role:
    Restore(role, nil)                 落 Defaults
    SeedChainSnapshot(sha256(Defaults(role)))
  C 轮  convertRetiredFramework        LEGACY(framework-migration),§3
        容器还没有自己的记录(第一次启动)时,每个不在 Roles() 里的链上条目:
    HandleLegacy(role, plaintext)
        以后的启动,且 settings 文档没有 model 时:
    SeedFromLegacy(role, read)
  owner settings:
    settings.Parse(/provision 下发的 blob)   attestor 存着的那份文档
    SeededSettings()                   可选;仅当文档里没有 model 时——从链上
                                       回收的 pin,main.go 用
                                       report.SeedSettings 持久化,发生在
                                       第一次提交丢掉那条条目之前
  播种 #1:对所有 role 跑 EvolutionFor  → currentSnapshot(Start 前)
  manager.Start:
    PreStart → RenderSettings(settings.ResolveForRegistry(ctx, doc, credential, registry))
    Start(ctx, RuntimeContext)         spawn;上游监听后才返回
    MonitorExit(cb)                    布置死亡监视
    Liveness(ctx) 每 5s                探针循环开始
  Prepared(ctx)                        可选;框架能接消息时返回
    没有它:sleep 5s,然后
    播种 #2:对所有 role 跑 EvolutionFor → currentSnapshot(settle 后基线)

稳态:
  每 30s      watcher:对所有 role 跑 EvolutionFor;漂移 ⇒ OnDrift
  漂移时      handleDrift:
                uploader.Apply:按需调 Defaults()/LoadEntry() → 一笔 chain.Update
  进程死亡    MonitorExit 触发:err 非 nil ⇒ 重启(带退避的 Stop+Start);
              nil ⇒ 等 Liveness 裁决
  每次 spawn  manager.preStart → RenderSettings(首启、Reload、crash-restart;
              settings.Resolve 每次重跑,endpoint/预算/reasoning 标志都取自
              实时目录)
  POST /_seal/settings(owner 签名 + 绑定 body 摘要)
              换文档 → RenderSettings → manager.Reload
              (渲染失败 ⇒ 回滚这次替换,什么都不持久化)
  POST $SEAL_SIGN_SOCK/settings(agent)
              RenderSettings → manager.Reload;**不**持久化——下次重启回到
              owner 的文档
  /_seal/auth(验证通过) AuthResponse(ctx)
```

`Prepared`(`framework.Preparer`)会一直问到它返回 nil;到那时才上报"运行中"。
`ErrNoReadySignal` 表示这个版本的框架没有这种信号。这时,以及 adapter 没有
`Prepared` 时,由 `main.go` 的 `settleDelay`(从第一次询问起 5 秒)代替,之后再读一遍各个 role,
让 `/hello` 显示框架启动时写下的内容。

## 7. `RuntimeContext`:sealed 交给你 `Start` 的东西

| 字段 | 内容 | 说明 |
|---|---|---|
| `PublicURL` | `http://8080-<sandboxId>.<proxyDomain>` | 本地开发时为空;通过 env / 文件 / 配置暴露给 agent,让它知道自己的地址 |
| `SealSignSock` | `/run/seal-sign.sock` | agent 专用签名端点(§8);告诉你的 agent 它在哪 |
| `AgentSeal` | 从 `agent_seal_priv` 公钥派生的 0x 地址 | agent 的 TEE 身份地址 |
| `AgentID`、`Owner`、`ChainRPC`、`ContractAddr`、`ChainID`、`AttestorURL` | 链上 bootstrap 输出 | 公开链上事实,不是秘密;注入 agent 的 context 让它能推理自己的身份 |
| `VerifiedFeedbackAddr` | 来自 `VERIFIED_FEEDBACK_ADDR` 的 VerifiedFeedbackRegistry proxy 地址;未设置、格式错误或为零地址,或其 `getIdentityRegistry()` 不是 `AGENTIC_ID_ADDR` 时为空 | serve-proof 的 validator(EIP-191 version `0x00`)。由 sealed 自己拿它签名——adapter 无需处理;为空 ⇒ 任何路由都不带 `X-Agent-Proof` |
| `SealedVersion` | sealed 二进制的 git hash | 用于 proof/元数据表面 |
| `FrameworkHash` | sealed 镜像的 `"0x"+sha256` | 签进 serve-proof 的 AgenticID Framework code hash |
| `CredProxy`、`CredHTTPSProxy`、`CredCAFile`、`CredCABundle`、`CredSock`、`CredRevealSock`、`CredGitConfig` | owner 凭据代理、它的 socket 以及 git 凭据助手的配置([CREDENTIALS.zh.md](CREDENTIALS.zh.md));代理关闭时全部为空 | 把 `rt.CredentialEnv()` 追加到框架的环境变量,并把 `CredSock` / `CredRevealSock` 传进 `platform.RuntimeSnapshot`,让 agent 知道如何使用凭据 |
| `CredHold` | 代理关闭时为 nil | `CredHold(name, baseURL, headers, value)` 让 sealed 保管原本要交给框架的值(推理 key):框架拿到占位符和经代理访问的 `baseURL`。0g-harness 对模型 key 使用它(`holdInferenceKey`) |

**这里刻意没有的东西:配置。** `RuntimeContext` 在首次 Start 时被捕获、之后
每次重启原样重放,所以装在里面的东西会被冻在容器这一辈子里,运行期改的配置会被
下一次重启退回。owner 的文档通过 `RenderSettings` 到达你的 adapter,每次 spawn
前重渲染一遍(§5.5)。

有四个字段不是给 adapter 用的:`Provider`、`Model`、`ZGComputeRouted` 声明了但
从不填写,`APIKey` 装的是 create/reset 时交来的 key(LEGACY(model-key))。凭据和
pin 一律从 `settings.Resolved` 取(0g-harness:`harness/spawn.go` 的
`bridgeEnv.apiKey`)。

剩下的拿来做什么是 adapter 的策略。0g-harness 用它们构造一个
`platform.RuntimeSnapshot`,拼出 agent 文档(`platform.AssembleAgentDoc`)放进
模型的系统提示(§12),并给 harness 进程传一份白名单环境变量,从不继承 sealed
的环境(`environ()`:其中有 `AGENT_PUBLIC_URL`、`SEAL_SIGN_SOCK`、
`AGENT_SEAL`、`SEAL_OWNER`,然后是 `rt.CredentialEnv()`)。无论你选哪种通道,
记住 §5.3:平台产出的东西一样都不能进入被追踪 role 的 plaintext。

## 8. sealed 在你的进程周围跑着什么

这些是白送的;设计你的框架的对外表面时按它们的存在来假设:

- **`:8080` 签名反向代理** ——签名路由上的响应(runtime 自己的端点如
  `/hello`,以及 agent 注册的 `/api/*` 服务)都带 `X-Agent-Proof` 头:
  `agent_seal_priv` 以 EIP-191 version `0x00` 对 ServeProof 的签名,
  绑定 VerifiedFeedbackRegistry(`VERIFIED_FEEDBACK_ADDR`)。你的框架
  声明的路由(chat/UI)、健康/日志端点和 WebSocket 升级都不签名。
  envelope 是扁平的:`agent_id`、`submitter`、`timestamp`、`deadline`、
  `task_hash`、一个由链上存储 root 组成的 `data_hashes` 列表、
  `framework_hash`,以及仅供诊断的 `validator`。它不带 `content_hash`,那个只留在内部做 drift 检测。
  没有可用的 `VERIFIED_FEEDBACK_ADDR`(已设置、且在链上锚定到 `AGENTIC_ID_ADDR`)
  时不发这个头。你的上游只需在
  localhost 上提供明文 HTTP。
- **`GET /hello`** ——签名的自我介绍:agent 身份、当前 `data_hashes`、
  `public_url`,以及服务列表,每项带 `kind`:`runtime`(`/hello`)、`agent`
  (agent 接口:agent 在 loopback 上自己运行、通过 `POST $SEAL_SIGN_SOCK/services`
  注册的后端,不是各框架的 manifest 文件)或 `hosted`(托管程序,附它运行的
  `version` 和审计用的 `release` 路径;见 MCP_SERVICES.zh.md)。sealed 在容器
  重启后保留 agent 接口(绑定 owner 和 seal);注册时带 `start` 命令的,sealed 以
  agent 用户身份自己运行它的后端,退出后再次启动:环境为 `PATH`、`HOME`、凭据代理
  的设置、`AGENT_PUBLIC_URL`、`SEAL_SIGN_SOCK` 和 `AGENT_SEAL`(不含框架自己的
  变量),运行在独立的进程组里,条目被删除或修改时 sealed 杀掉整个进程组。一个后端
  地址只有一条启动命令;`GET /services` 报告每个这样的后端的状态、启动次数、上次
  退出原因和最近的输出。
- **`POST /_seal/auth`** ——§5.7 的 owner 鉴权流程。
- **`unix:///run/seal-sign.sock`** ——`POST /sign/personal_sign`、
  `/sign/typed_data`、`/sign/transaction`;仅容器内可达。agent 就是
  靠它以 AgentSeal 身份签名而永远不持有私钥。socket 自己只强制一条
  不变量:只签 `0x19 0x45` personal message、`0x19 0x01` EIP-712
  digest 和它从字段组装的交易,永不签裸 hash 或 EIP-191 version
  `0x00` 数据(serve-proof 所在的域;见
  [TRUST_MODEL.zh.md](TRUST_MODEL.zh.md))。除此之外,*拒签政策活在
  agent 的教义里*(见 [AGENT_DOCTRINE.zh.md](AGENT_DOCTRINE.zh.md)),
  agent 文档把它带进模型的系统提示(§12),让来自外部 prompt 的签名请求被
  拒绝。如果你的 adapter 把 socket 桥接成 agent
  工具(像 0g-harness 的 `seal-tools` 挂载运行时的 MCP 工具那样),它只能转发到这几个端点,**绝不**
  能加裸 hash 或 `0x00` 签名路径。任何一条都会让 agent 能伪造
  serve-proof。
- **`/log`、`/log.html`、`/log/agent`(`.html`)** ——bootstrap 和
  子进程的实时日志。把框架的 stdout/stderr 落到文件(`framework.OpenLog`)并
  实现 `framework.SubprocessLogProvider`,子进程日志页就会点亮。

## 9. 不变量清单(a.k.a. 如何不 phantom-drift)

下面每一条都出过真实 bug;违反任何一条,watcher 都会把它变成无限
重传循环或无声的身份分叉。

- [ ] `EvolutionFor` 对相同状态字节级确定。
- [ ] `Restore(x)` 后 `EvolutionFor` == `x`(leaf)/ `StripStoragePtrs(x)`(manifest)。
- [ ] `Restore(role, nil)` 后 `EvolutionFor` == `Defaults(role)`。
- [ ] `Defaults(role)` 跨 adapter 版本字节稳定。
- [ ] Manifest 输出是 empty-ptr,条目按 path 排序,dir 条目走确定性 tar.gz。
- [ ] `LoadEntry` 的字节 hash 等于 `EvolutionFor` 声明的 `content_hash`。
- [ ] 平台产出的东西不进入任何被追踪 role(§13 第 2 条);不得不进入时,有 marker 包裹并在 hash 前剥除。
- [ ] 任何"plaintext 是按键过滤的文件"的被追踪 role 用键 allowlist、不用 denylist。
- [ ] 没有为框架的配置文件声明 role,且 `RenderSettings` 写出的东西都不在被追踪路径里。
- [ ] `RenderSettings` 幂等——同一份 `Resolved` 渲染两次字节相同,目录故障的开机也一样。
- [ ] `RenderSettings` 先合并 owner 的 overlay(`s.Others`),再把平台自有的键写在上面;没有任何平台值靠排除清单来守。
- [ ] `RenderSettings` 对 owner 或 agent 写的任何东西都不返回错误——它在每次 spawn 前跑,报错就等于一个起不来的 agent。
- [ ] 平台键只在平台真的知道时才写:`Effort()` 的三种结果保持三种,`RequestMaxTokens() == 0` 意味着什么都不写,而不是写个猜测。每次请求的输出预算用 `RequestMaxTokens()`,绝不用目录原值——原地编辑的文件要删掉为别的模型写下的预算。
- [ ] per-boot 凭据、以及平台自己拥有的 provider 块,都不能从 overlay 供给。
- [ ] `Start` 从 `RenderSettings` 存下的东西取 pin,绝不重新解析它写出去的某个文件。
- [ ] Restore 跨 role 可交换、单 role 幂等。
- [ ] `HandleLegacy` 幂等,对未知 role 永不报错。
- [ ] `Start` 在上游接受连接后才返回;重启不重做首启工作、不覆盖 agent 自我修改。
- [ ] `Stop` 不留占着上游端口的孤儿。
- [ ] `MonitorExit` 每个 spawn 的进程恰好触发一次;exit-0 不由你的代码当 crash 处理(manager 负责)。
- [ ] `FrameworkFacts()` 返回非空 `Tracked`——agent 被告知持久状态落在哪(§11 步骤 10)。

## 10. 测试你的 adapter

从你的 adapter 包的测试里跑共享 conformance 套件
(`internal/framework/conformance`)。它把 §9 的不变量落成可执行断言
(role 结构检查、Defaults round-trip、fixture round-trip + 确定性 +
LoadEntry hash 一致性、Restore 交换律、未知 role 错误契约、FrameworkFacts 非空),
对着你的真实实现跑。0g-harness 在 `harness/conformance_test.go` 里跑它:

```go
func TestConformance(t *testing.T) {
    conformance.Run(t, conformance.Config{
        New: func(t *testing.T) framework.Framework {
            dshHome = t.TempDir()           // 重定向磁盘根
            return New()
        },
        Fixtures: []conformance.Fixture{ /* 逐 role 的样例内容 */ },
    })
}
```

把 conformance 红灯当成白捡的生产事故看待。这个套件不需要装框架,正是它让
adapter 的状态那一半能在进程那一半存在之前就做完并验证(§13 第 5 条)。

fixture 要遵守的一条规则:

- **fixture 必须是 canonical 字节。** leaf fixture 与 `EvolutionFor`
  输出做字节级比较,所以要按你的 adapter 的 canonical 编码写(紧凑
  JSON、键排序)。

**conformance 套件不覆盖 `RenderSettings`** —— 它只跑 role 管线,而那是磁盘
状态的纯函数;渲染依赖实时的 router 目录。这部分要你自己测,而且要对着真实故障
测、别用 stub 返回值:0g-harness 的测试把目录指向一个会失败的服务器
(`deadCatalog`,经 `inference.SetCatalogURLForTest`),让 `settings.Resolve`
产出真正的故障形态——启发式 facts、`CatalogSourced=false`、未决的 `Effort()`
——因为那里的缺陷长在这两半的接缝里,不在任何一半内部(`harness/settings_test.go`:
`TestRenderSettings_EffortHandlesAllThreeOutcomes`、
`TestRenderSettings_HeuristicBudgetIsNotPassedToTheBridge`)。

conformance 之外,再补 adapter 特有的测试:persona 摄入
(`harness/persona_test.go`);渲染幂等;overlay 规则——overlay 跟平台键冲突时
平台键存活、畸形 overlay 永不让渲染失败(`harness/settings_test.go`);原地编辑
文件的渲染,还要测 owner 从文档里**删掉**的键要从文件里消失、而 agent 后来对同
一个键的改动不能被撤;以及,如果你的 adapter 往被追踪文件里注入东西,注入剥除
round-trip(注入后断言 `EvolutionFor` 和 `LoadEntry` 输出不变——见
`platform/markers_test.go`)。

想在真实循环里接入你的 adapter:本地不设 `ATTESTOR_URL` 跑 sealed
(只服务 `/healthz` + `/log`,跳过 provision/bootstrap),或用 dev
沙箱对 0G testnet 跑——env 表面见
[ARCHITECTURE.zh.md](ARCHITECTURE.zh.md) §8。

## 11. 移植清单

1. 在 `internal/framework/<yourfw>/` 实现 `framework.Framework` +
   `MonitorExit`,并在 `main.go` 里构造它,替换 `harness.New()`:sealed 只编译
   一个 adapter。以 `internal/framework/harness/` 为模板。
2. 声明你的 role 集;逐 role 决定 Leaf 还是 DirectoryManifest。
   **不要为你的配置文件声明 role**(§3)——那个文件是步骤 4 的产物,
   不是 agent 状态。
3. 实现 `HandleLegacy["persona"]`——强制的协议种子翻译,只翻
   `system_prompt` 那一半(§5.4)。不要持久化种子里的 `inference`;像
   0g-harness 那样,经 `framework.LegacySettingsSeeder` 交给平台。
4. 实现 `RenderSettings`(§5.5):把 `settings.Resolved` 放到你的框架读得到
   的地方,幂等,owner overlay 在先、平台键写在上面。per-boot 凭据和平台
   自有的 provider 块不许从 overlay 来;每个平台键都以"平台真的知道这个值"
   为门;对 owner 或 agent 写的东西一律不返回错误。你的框架的 agent 可能在
   settings 文档之外把 pin 带在链上时,还要实现
   `framework.LegacySettingsSeeder`,好在第一次提交丢掉那条条目之前把 pin
   回收出来。
5. 实现适用的可选能力接口(§2.2),并写编译期断言。
6. 用每个 role 的 fixture 跑 conformance 套件(§10);补 conformance 不覆盖
   的渲染测试(幂等、目录故障、overlay 顺序),以及 persona 摄入测试。
7. 镜像(`images/harness/Dockerfile`)创建 `agent` 用户
   (`useradd --system --no-create-home --home-dir /home/agent --shell
   /usr/sbin/nologin agent`;在已带该用户的 base 上,用 `usermod` 把该账户的
   家目录指向 `/home/agent` —— 从账户数据库而不是 `HOME` 取家目录的工具(ssh、
   走 ssh 的 git)依赖这一点,不一致时 sealed 会在启动时记一条日志;`/home/agent`
   由 sealed 自己创建),sealed 以 root 运行;你的 `Start` 必须经
   `privsep.AgentCommand`(内部会应用 `privsep.Drop`)起进程。没有可用的
   `agent` 账户 —— 缺失,或映射到 uid/gid 0 —— 或 sealed 无法把 root 家目录
   收紧为仅 root 可写、无法创建 agent 的家目录时,sealed 会拒绝 provision
   (`privsep.Required`,它的错误写明原因和修法),该镜像上的部署一个都上不了线(显示为 `offline`)
   —— 这是有意的:信任合约登记的是 hash,不是构建内容。镜像还必须保持工具链归
   root 所有:sealed 按名字解析的每个命令 —— 以 root 经 `RootCommand` 运行的
   (`0g-storage-client`),以及以 agent 经 `AgentCommand` 和 `Sweep` 运行的
   (你的框架 CLI、node、pkill)—— 都必须位于整条解析后路径都归 root 所有、
   且他人不可写的 PATH 目录里,二进制本身也必须归 root 所有。release tarball
   以 root 解压时会还原它构建时的 uid,所以 `images/harness/Dockerfile` 用
   `tar --no-same-owner` 解压 node,然后在某个所需命令不满足条件时让构建失败
   (见 QUIRKS.md)。否则 `Start` 会以 `not found in a root-only PATH directory`
   失败,`Sweep` 退化成一行日志,启动日志里会列出被拒绝的 PATH 条目
   (`privsep: PATH entry not used ...`)。agent 进程是你的 adapter 以 root 身份
   所做一切的不可信输入,所以 adapter 契约还要求:
   - **绝不移交 `$HOME`;把你的目录树链接进 agent 的家目录。** agent 有自己
     的家目录 `/home/agent`,它是 agent 运行的一切进程的 `HOME`,也是
     `AgentCommand` 的默认工作目录(spawn 可以把另一个 agent 拥有的目录设为
     `Dir`,0g-harness 就设成它的框架目录树);`/root` 保持
     `root:root 0711`。只对你的框架目录树调用 `privsep.OwnTree`(它会拒绝
     `/`、root 家目录、任何 PATH 目录或 sealed 可执行文件的祖先目录,以及
     sealed 状态目录里、或 sealed 所运行二进制的包目录里的任何东西),再调用
     `privsep.LinkAgentHome(".<框架>", <你的目录树>)`,让你的 `FrameworkFacts`
     告诉 agent 的 `~/...` 路径仍然指向那棵树;并在你的 `New` 里声明你交出的
     每棵目录树(`privsep.DeclareTree`):启动时 sealed 会把 `/root` 里可能被
     其他 uid 改过的东西(按属主、权限位或 POSIX ACL 判断)移走,只有声明过的
     目录树除外(框架期望放在某棵声明过的目录树里的条目,可以改为移到那里,
     `privsep.DeclareRelocation`);位于 `/root` 和一棵声明在更深处的目录树之间的
     目录留在原处,但会被改为 root 所有。在 spawn 环境里放
     `HOME=` + `privsep.AgentHome()`,并且也在那里点名这棵树:用你的框架取家
     目录或状态目录的那些变量(0g-harness 是 `DSH_HOME`),设为 `/root` 下的
     绝对路径,让框架推导的任何路径都不经过 `HOME`;对你列出的每个版本都要核实,
     也要核实框架的插件:它们可能不管这些变量,从 `HOME` 取默认位置:有配置键的,
     把这个位置钉进渲染出的配置;没有的,告诉 agent。只有没有变量能管到的路径才
     钉进渲染出的配置:一个配置键可能不只代表一条路径。链接只是给 agent 的便利,
     只靠它找到状态的框架会跟着 agent 把它指向的地方走。sealed 自己的代码继续
     使用绝对路径,从不解析这个链接。
   - **用 `AgentCommand` 起进程;root 只通过 `RootCommand` 执行命令,且
     绝不运行框架 CLI。** 读取 agent 可写状态的 CLI(配置校验、import
     探测)以 agent 身份运行,用带截止时间的 context,经
     `privsep.BoundedOutput` 收集输出;版本探测是静态读取;只有必须写 root
     所有前缀的工具链命令才以 root 运行,且经 `RootCommand`,并且它们的环境
     变量必须让它们碰不到你的框架目录树;你往 root 命令环境里追加的只能是固定
     值,且不指向任何 agent 可写的路径,它的工作目录只能经 `privsep.RootDir`
     设定 —— 不是仅 root 可访问的目录会被拒绝。不要在
     privsep 之外构造或改动命令的身份:不构造 `exec.Cmd`、`SysProcAttr` 或
     `Credential` 值,不引用命令的 `SysProcAttr` 或 `Credential`,不给它的
     `Path`、`Args`、`ExtraFiles` 赋值,不取这些字段或它的 `Env`、`Dir` 的
     指针,不复制它的 `Args`、`Env`、`ExtraFiles` 切片(副本与命令共用底层
     数组),也不用 `unsafe` 或 `reflect`(`reflect.DeepEqual` 除外)从别的
     途径碰到它们。命令只交给本模块里把它当作命令接收的代码 —— 绝不交给
     模块之外的函数(`json.Unmarshal` 这类基于反射的解码器会设置它的字段)、
     接口或函数值。结构测试按类型检查以上全部:每个包都对照 `os/exec` 做类型
     检查,所以无论命令从哪里来、文件导入了什么,字段是不是命令的都看得出来
     (`rootside_types_test.go`;`TestRootSideGuardFlagsEveryForbiddenShape`
     用预置的代码跑这些规则)。
   - **框架目录树里的所有文件访问都经 privsep 的 fs 辅助函数**
     (`ReadFile`、`ReadDir`、`Lstat`、`Open`、`WriteFile`、`WriteFileFrom`、
     `MkdirAll`、`EnsureDir`、`Remove`、`RemoveAll`、`Rename`);跳过
     `privsep.Refused` 报告的条目(链接、特殊文件、属于他人的硬链接 —— 对
     leaf role 视为不存在)。用 `manifest.DirEntryOf` 和 `manifest.FileEntryOf`
     构造 manifest 条目:它们套用这些规则,并把超过大小上限的条目保持住
     (`manifest.Held`),让这个条目保持已提交的版本,而该 role 的其余部分照常
     提交;在 leaf role 里,把 `privsep.ErrTooLarge` 作为错误返回,让该 role
     保持已提交的版本。以 `privsep.ErrBusy` 被拒的读取(文件属主持有它的
     lease)绝不等于文件不存在:同样作为错误返回,该 role 就跳过这一轮(启动时
     保持已提交的版本)。`Restore` 和 `RestoreEntry` 写入的 role 目录用
     `privsep.EnsureDir(<你的目录树>, dir)` 创建,它会替换 agent 在那里留下的
     链接或文件,而不是让启动失败。你产出的每个条目名都经 `manifest.Carries`,
     收到的条目路径用 `manifest.ValidEntryPath` 检查。sealed 自己的记账放在
     `framework.StateDir`(`StatePath`、`ReadState`/`WriteState`),日志用
     `framework.OpenLog`。`internal/framework/rootside_guard_test.go` 里的
     结构性测试会在 `internal/privsep` 之外直接、基于路径地使用 `os`、
     `syscall`/`unix`(它们所有带字符串参数的函数 —— 少数几个除外 —— 以及
     原始 syscall 入口)、`filepath` 遍历、`os/exec` 函数(或
     `golang.org/x/sys/execabs`、`net/http/cgi`、`plugin.Open`)、上面那些
     命令字段的用法、unix socket 监听或 `net/http` 文件服务时失败 ——
     `allowedDirectCalls` 里逐个计数、各自写明
     其路径为何仅 root 可访问的调用点除外 —— 并钉住哪些函数可以调用
     `RootCommand`(以及可运行哪些二进制)、哪些必须经 `AgentCommand` 起
     进程、哪些必须链接目录树,以及交出的每棵目录树都已声明:新增的 spawn、
     工具链调用或例外要连同理由一起加进去。
   - **`Stop` 在每条路径上都调用 `privsep.Sweep(<模式>)`**,它以 agent 用户身份
     SIGKILL 你框架进程的残留(因此碰不到 root 的进程)。这个模式由 `pkill -f`
     匹配你的进程**实际**的命令行:解释器脚本以 `<解释器> <解析后的脚本路径> ...`
     运行,框架还可能给自己改名。0g-harness 按它的包入口脚本路径清扫。不要结束
     所有 agent 进程:agent 经 sign socket 注册的后端在框架重启后继续存在。
8. attestor:`ATTESTOR_FRAMEWORKS`(`name[:image]`,`attestor/.env.example`)
   写 attestor 提供的框架和它的镜像;每次部署把它的第一项记在部署行上,
   `GET /config` 公布它。不在 `KNOWN_FRAMEWORKS`
   (`attestor/crates/shared/src/config.rs`)里的名字会在启动时记一条 error 日志。
   对 attestor 来说名字是不透明字符串;iData 里没有任何东西选择它。
9. 让拒签教义(见 [AGENT_DOCTRINE.zh.md](AGENT_DOCTRINE.zh.md))到达模型,别让
   签名 socket 变成 prompt 注入请求的开放签名器。它是共享的 `platform.Build`
   内容的一部分,所以这只是一条投递路径:放在框架权威指令通道里的 agent 文档
   (§12)。
10. 用必答的 `FrameworkFacts()` 方法填入你框架自己的事实——填**值**,不写文字。
    `platform.RenderFrameworkFacts` 持有全部平台机制文字(sealing、gas、大小上限、
    版本清单、配置 allowlist),对每个框架逐字一致地渲染;你只返回一个
    `platform.FrameworkFacts` 结构,填因框架而异的部分:`Home`、`Tracked`/
    `Untracked` 路径(每条带一句说明)、`DurableHints`、`Notes`(与追踪无关的
    工作规则——你的框架怎样展开 `~`、它会或不会从哪里读取文件;单独渲染成一个
    列表,所以不会读成未追踪路径),以及——仅当你某个**被追踪** role 本身是
    按键过滤的文件时——`ConfigFile` + `ConfigKeys`,它们渲染出"只看这几个顶层键"
    那段。0g-harness 把这一对留空:它不渲染文件,它的 `Untracked` 说明模型和路由
    根本不是它家目录里的文件(`harness/platformtext.go`)。
    `platform.AssembleAgentDoc(pc, facts)` 把平台那几段和你渲染出的事实拼成一份
    agent 文档。conformance 的 `FrameworkFactsNonEmpty` 会在你留空时让构建失败。
    这是构造上防漏的:平台机制文字不归你写,所以你既不会把机制讲错、也不会悄悄
    漏掉一段,agent 也永远不会缺少"持久状态落在哪"的说明。渲染出的带 `()` 占位
    模板见 [AGENT_BIBLE.md](AGENT_BIBLE.md)。
11. **安全——为框架的任何控制/管理 UI 声明 route 之前,先审计它。**
    `FrameworkRoutes` 决定 sealed proxy 向持 token 的 owner 暴露什么。
    只声明**受限的、语义收窄的**接口(chat API 是安全默认——它无法开
    shell 或读文件)。**在逐一审计过框架 web dashboard / 控制台底下的每个
    端点之前,不要为它声明 route**:这类 UI 是给**完全信任的本地单用户**
    设计的,几乎必然内嵌 web 终端(shell)、文件浏览器、和/或 code 执行。
    一旦代理给远程 owner,就是绕过整个 TEE 隔离 + serve-proof 模型的后门
    ——owner 能开 shell、读密钥(`.env`、config 的 api_key)、探 sealed
    进程(`/proc/1`)、危及 agentSeal 材料(TRUST_MODEL 的"owner 无法离线
    伪造 serve-proof"正是建立在 owner **拿不到**这种访问之上)。规则:
    **受限接口默认暴露;框架完整 UI 只有在逐端点审计证明其下无 shell/文件/exec
    可达后才暴露。**拿不准就别声明 route——未声明的前缀在 proxy 层 404。route
    还可以列出确切的 endpoint(`Route.Endpoints`:方法和路径,`{id}` 匹配一段),
    proxy 就只转发这些:没列的路径 404,没列的方法 405。DSH 自带一个完整的
    dashboard(`apps/web`),带文件浏览器,还有一个能从界面上直接关掉任意组合
    插件、完全绕开 agent 的设置页;不为它声明 route,0g-harness 在它声明的每条
    route 上都列出 protocol v1 的 endpoint(§14)。

## 12. 平台文字与指令通道

agent 文档(`platform.AssembleAgentDoc(platform.Build(...),
FrameworkFacts())`)是告诉模型它的身份、教义和环境的东西。模型信不信它,取决于
两条规则:

- **作者分工。** 平台文字(`platform.Build`、`platform.RenderFrameworkFacts`)
  只讲教义和平台机制;关于框架的每一个事实——路径、升级命令、配置语义、工具名、
  注入的文件名——都归 adapter,经 `FrameworkFacts` 给出(§11 第 10 步)。平台
  文字里出现一个框架名词,就是在告诉某个 agent 关于它自己运行时的假话,而一个
  经过安全调优的模型会把对自己运行时的错误描述当成 prompt 注入
  (`platform/context_test.go` 的 `TestBuild_NoFrameworkNouns`)。
- **权威通道。** 通过框架的权威指令通道——系统提示——投递这份文档,而不是通过
  框架视为参考性质的记忆或 context 文件:经记忆通道拿到身份的模型可能否认它。
  在真实启动上验证模型确实认领了这个身份;不要假设注入就会生效。删不掉的通道只能
  作为双保险加在权威通道之外。

0g-harness:sealed 知道模型的 endpoint 时(平台路由的模型,或原生 provider 的
官方 endpoint——`modelEndpoint`),harness 经 sealed 的推理路由
(`internal/inferproxy`)调用模型,路由把 agent 文档放在每个请求系统提示的末尾,
harness 的代码因此无法把它漏掉(`SEAL_AGENT_DOC_ROUTE=inference`)。对 sealed
不知道 endpoint 的 provider,`Start` 把文档写到框架家目录之外的
`/run/seal-agentdoc.md`(`agentDocPath`),由 harness 自己放进系统提示
(`SEAL_AGENT_DOC`)。两种情况下,平台产出的东西都不在任何被追踪 role 里
(§13 第 2 条)。

## 13. 移植规则

适用于任何 adapter 的规则;0g-harness 每条都遵守。

1. **追踪框架的持久状态,不追踪它的活动。** 找到框架自己在哪里把持久状态和
   单个会话的状态分开,只追踪持久的那一半。0g-harness 追踪人设、skill 和记忆;
   它的会话日志(`conversationPath`,只追加,每一轮都在长)不追踪,一个会话要
   让另一个会话知道的东西属于记忆(`harness/paths.go`、`harness/platformtext.go`)。
2. **平台产出的字节不进入任何被追踪 role。** 经被追踪文件之外的通道投递 agent
   文档(§12):不需要 marker、不需要剥除,单个沙箱的事实也漏不进链上身份。
   0g-harness 的 `APPEND_SYSTEM.md` 只装 owner 的人设字节;harness 从
   `SEAL_PERSONA_PATH` 指向的文件填它的人设位置。只有框架只能从被追踪文件里读到
   文档时,才用 `platform.UpsertMarkedSection` 包裹、在 hash 前用
   `platform.StripInjected` 剥除(字节级精确的 round trip,
   `platform/markers_test.go`)。
3. **推理 key 不交给框架。** key 来自 `settings.Resolved.APIKey`,绝不来自
   `RuntimeContext`。sealed 知道模型 endpoint 时,0g-harness 从不把 key 交出去:
   凭据代理只在 endpoint 的主机上填入它(`holdInferenceKey`、
   `RuntimeContext.CredHold`),或由 sealed 的推理路由设置它,harness 拿到的是
   占位符(`routedKeyPlaceholder`)。只有 sealed 不知道 endpoint 的 provider,
   harness 才在环境变量里拿到 key(`SEAL_MODEL_API_KEY`)。key 永远不在渲染出的
   settings 环境变量里(`TestRenderSettings_KeyIsNotInTheRenderedEnv`)。
4. **钉住你运行的东西,并在构建它的地方检查这个钉。** 0g-harness 只从官方版本包
   运行,sealed 按哈希从信任合约的 harness 名单安装它(`LayeredRuntime`,
   LAYERS.zh.md §5);包的 `npm-shrinkwrap.json` 锁定它下面的 DSH 包,所以一个
   harness 版本对应一棵确定的依赖树;`images/harness/Dockerfile` 里的包构建在装上
   的 0g-harness 版本不等于 `whitelist.go` 中 `supportedVersions` 的最后一项时
   失败。核实你钉住的制品里装的是什么,而不只是它的名字。
5. **状态那一半可以在进程那一半之前做完。** role、规范化、`Defaults` 和
   `FrameworkFacts` 都是磁盘状态的纯函数,所以 conformance 套件(§10)在完全没装
   框架的情况下就能验证它们(`harness/conformance_test.go`)。先把它们落地,进程
   那一半就能单独评审。
6. **框架进程要先用真实的依赖包跑一遍再发。** 模块形状类的错误(对只有具名导出
   的模块用 default import、把一个 provider 和它已经注册过的基类同时挂上)只会在
   启动时暴露成一个永远不 listen 的容器。0g-harness 的端到端测试用锁定的依赖树
   跑它的真实进程。

## 14. 参考 adapter:0g-harness

0g-harness(`internal/framework/harness/`;
[0g-harness](https://github.com/0gfoundation/0g-harness))由 DeepSeek
Harness(DSH,`@deepseek-ai/dsh`)的插件包组合而成:模型、工具、skill、会话、
存储、乃至系统提示本身,每一样都是独立版本化、独立可替换的插件包(约 50 个)。
它没有"框架自己的那个配置文件"这种东西;组合本身(装哪些插件、什么顺序、什么
配置)就是平台结构:它放在 0g-harness 包里(`src/composition.mjs`),由 sealed
按哈希安装(镜像不带包),所以组合跟着包哈希走,agent 改自己家目录也改不动下次
启动挂什么。组合与能力档位见
[`internal/framework/harness/README.zh.md`](internal/framework/harness/README.zh.md)。

**Role**(`harness/harness.go` 的 `Roles()`)。`$DSH_HOME` 是 `/root/.dsh`
(`dshHome`),交给 agent 用户,并以 `~/.dsh` 链接进它的家目录。

| Role | Shape | 盘上位置 | 装的是什么 |
|---|---|---|---|
| `APPEND_SYSTEM.md` | Leaf | `$DSH_HOME/APPEND_SYSTEM.md` | owner 人设,原样字节。DSH 没有"从文件追加到系统提示"的约定,它自己的 `persona` 概念是组合里的一个配置值,属于平台结构;所以这些字节靠 harness 自己的代码送到模型面前——启动时从 `SEAL_PERSONA_PATH` 指向的文件填进人设位置——而不是经过 DSH 自己会读的某个文件 |
| `skills/` | DirectoryManifest | `$DSH_HOME/skills/` | DSH skill 发现表里 rank 400("user-dsh")的那个根(`docs/subsystems/skills.md`):目录包(`<name>/SKILL.md`)和扁平文件(`<name>.md`)都追踪;本地 skill provider 保留的子目录(`.system`)被排除(`harness/skills.go`) |
| `memory/` | DirectoryManifest | `$DSH_HOME/memory/` | agent 的私有长期记忆,只在 owner 自己的会话和任务里用:每条记忆一个 `<name>.md`,直接放在这个目录里,再加上索引 `MEMORY.md`,每个文件一个 entry。子目录、点文件、链接和空文件不追踪(`harness/memory.go`) |
| `memory-public/` | DirectoryManifest | `$DSH_HOME/memory-public/` | agent 的公开长期记忆,同样的形状:在 owner 会话之外也可以用的知识。harness 只在 owner 明确要求时才写这里 |

- `APPEND_SYSTEM.md` 的 `Defaults` 是 `nil`,三个目录 role 是空 manifest。链上
  没有 `memory/` 条目的 agent 在 B 轮恢复成空默认值,它和空目录的演化结果相同,
  所以 agent 写下第一条记忆之前什么都不会提交。
- `KeepsUncommitted` 列出全部四个 role:它们都是 agent 自己写的内容。
- DSH 自己没有记忆;harness 用自己的系统提示段把记忆(超过一定大小时改为索引)
  放进模型上下文,每个模型步骤都重新读取(0g-harness `src/memory.mjs`)。两个
  role 里的每条记忆都写明确认它的 owner(`trusted_by`);只有它是当前 owner
  (sealed 作为 `SEAL_OWNER` 传入)时 harness 才信任它,所以转让后前任 owner 的
  记忆不用改写就成了参考。可信度是 harness 的事:对 sealed 来说两个 role 都只是
  文件。
- **没有配置 role。** harness 从进程环境变量读设置:`RenderSettings` 确定性地
  算出这些变量,`Start` 把它们交给它 spawn 的进程(`harness/settings.go`)。
  harness 不挂 `@deepseek-ai/dsh-settings-file`——它的热重载会把
  `$DSH_HOME/settings.yaml` 叠在组合之上,agent 改一下就能给自己注入任意推理
  路由;没有东西写或读那个文件。owner 的组合 knob 是一份 allowlist
  (`harnessKnobs`、`parseKnobs`);`workspaceContext` 被拒绝,因为它会送进系统
  提示的那个文件(`~/.dsh/AGENTS.md`)agent 可写,且不属于任何 role。
- **role 集之外的链上条目** 交给 `HandleLegacy`:`persona`(§5.4),以及
  `settings.yaml`,其中的 pin 经 `LegacySettingsSeeder` 回收(§5.5);其他的记
  日志并忽略(§3)。
- **harness 自己的源码不追踪。** DSH 邀请 agent 改写 harness 的源码——它有一段
  系统提示专门点出 checkout 的路径,让它的自省工具集 `dsh-tool-cordis` 能读能改。
  iData 装得下代码(一个 role 就是一堆字节),但一个持久的、链上锚定的框架源码
  role,需要在 agent 把自己改坏时有办法回退到基线——因为 `/reset` 是从链上重新
  provision,会把坏改动恢复回来;这个原语不存在。所以只追踪框架的数据面,
  harness 代码随容器生灭。

**进程那一半**(`harness/spawn.go`)。`Start` 以 agent 用户身份运行
`node <包>/bin/0g-harness.mjs`(`privsep.AgentCommand`,工作目录 `$DSH_HOME`),
环境变量由 `environ()` 构造,等 `127.0.0.1:8794` 接受连接后返回。harness 连同
平台插件 `seal-tools`、`subagent-guard` 在进程内组出整棵插件树——不走 loader、
不走 profile、不吃 `$DSH_HOME` 的任何 patch 层。它常驻一个 `Agent` 对象,owner
的轮次一次跑一个,每一轮的输出交给开启这一轮的一方:owner 的请求,或者(agent
自己开启的轮次,比如后台任务结束、提醒到点)收件箱。约束 agent 的是 doctrine
而不是权限弹窗:不装审批 UI,沙盒模式 `danger-full-access`,所以隔离墙是
privsep 的内核 uid 拆分,不是 DSH 自带的 sandbox 栈;也不装结构化提问工具,所以
问题以普通文字到达 owner,一句普通的后续消息就能接上同一个 turn 的上下文。
harness 把 `@deepseek-ai/dsh-*` 全家族钉在精确版本(这个家族的 `latest`
dist-tag 互不一致)。

`FrameworkRoutes` 声明 owner 的接口面:每条 route 都是 `Auth: bearer`、同一个
上游,各自列出取自 harness `docs/PROTOCOL.md`(protocol 1)的 endpoint,并在
`/hello` 里按 kind 公布:`chat`(`/v1/`:`/v1/chat/completions`,以及
`/v1/harness`、`/v1/interrupt`、`/v1/compact`)、`responses`、`inbox`、
`events`、`activities`、`tasks`、`task-feed`、`schedules`、`memory`、`files`、
`steer` 和 `sessions`。客户端只在 agent 声明了某个 kind 时才启用对应功能。每个
能力插件是什么、其余为什么故意不挂,见组合文档
[`internal/framework/harness/README.zh.md`](internal/framework/harness/README.zh.md)。
