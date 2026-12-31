# 0g-agentdna CLI 参考

[English](cli-reference.md)

> 适用于 `@0gfoundation/0g-agentdna` ≥ 0.5.0 · CLI 随 SDK 包一起发布，无需单独安装
> 下文每条命令、flag 和退出码都已对照 `sdk/typescript/src/cli/` 源码核实

## 1. 安装与基本概念

```bash
npm install @0gfoundation/0g-agentdna
npx @0gfoundation/0g-agentdna --help
```

一个入口，**两种形态**：

| 形态 | 调用方式 | 用途 |
|---|---|---|
| 交互 shell | 不带参数的 `npx @0gfoundation/0g-agentdna` 打开 manager 提示符（`0g-agentdna>`）；带上 agent 引用（`npx @0gfoundation/0g-agentdna 286`，或 `… use 286`）则直接进入该 agent 的会话 | 部署、对话、评分：日常人工使用 |
| 一次性命令 | `npx @0gfoundation/0g-agentdna <command>` | 诊断与自动化：都支持 `--json` |

要点：**一次性命令是 `doctor` / `status` / `list` / `settings` / `cred` / `operator` / `providers` / `releases` / `update`。** 十进制的位置参数是 agentId，`0x…` 开头的是 sealId：两者都打开该 agent 的会话，所以命令名和 agent 引用不会冲突。`help` 打印帮助（同 `--help`）。shell 自己的命令词（`login`、`whoami`、`deploy`、`balance`、`start`……）会被拒绝，退出码 2（`UNKNOWN_COMMAND`），修复办法是运行 `0g-agentdna`，在里面输入；其他词都是未知命令（退出码 2，`UNKNOWN_COMMAND`），看起来像拼写错误时会给出最接近的命令（`doctr` → `0g-agentdna doctor`）。

前提：**Node.js ≥ 22**（推荐：`nvm install 22 && nvm use 22`）。

## 2. 全局选项

| 选项 | 作用 |
|---|---|
| `--json` | 机器输出：stdout 只输出一个 `{ok, data \| error}` envelope；所有进度信息写到 stderr。不带它时，错误是 stderr 上的一到两行纯文本（`error (<CODE>): …` 和 `fix: …`），给出 owner 在当前所在位置就能运行的命令 |
| `--mine` | （仅 list）只列 `AGENTIC_PRIVATE_KEY` 名下的部署；需要 owner 签名，额外给出只有 owner 能看的字段（失败原因、sandboxId） |
| `--phase <p>` | （仅 list）按 phase 过滤：`deploying` `running` `stopped` `offline` `failed` |
| `--agents <id,…>` | （仅 operator issue）记录覆盖的 agent：十进制 agentId 或 `0x…` sealId，逗号分隔 |
| `--permissions <name,…>` | （仅 operator issue）平台可以做的事，取自 `start` `stop` `status` `session` `logs` `settings` `merge` |
| `--expires <days>` | （仅 operator issue）记录何时失效；省略则永不过期 |
| `--help` | 帮助文本 |
| `--version` | 包版本（与 SDK 的版本相同）；加 `--json` 时输出信封 `{ok: true, data: {version}}` |

`--json` envelope 的约定：

- `error = {code, message, remedy?, details?}`；bigint 序列化为十进制字符串；缺失的值为 `null`，从不省略。错误由 CLI 自己措辞时（服务器的 HTTP 应答、链上错误），`details.cause` 带原始文本
- doctor 把每项检查的结果放在 `(data|error.details).checks` 下，每项为 `status: pass|fail|skip`
- 未知 flag 立即报错，退出码 2

## 3. 环境变量与配置文件

环境变量**总是覆盖**配置文件：CI 和一次性运行从不碰磁盘。

| 变量 | 必需 | 说明 |
|---|---|---|
| `AGENTIC_ATTESTOR_URL` | 是，除非 `login` 已保存一个 | attestor 基础 URL：**一个 URL 确定整个环境**（合约、RPC、appId 都取自它的 `/config`）。生产环境 `https://agentdna.0g.ai`，测试网 `https://agentdna-testnet.0g.ai` |
| `AGENTIC_PRIVATE_KEY` | 否 | owner 私钥（`0x…` 十六进制）。**只能通过环境变量设置：刻意不提供 `--key` flag。** 有了它才能做所有写操作，使用所有需要 owner 签名的功能 |
| `AGENTIC_RPC_URL` | 否 | 覆盖 attestor 公布的 RPC |
| `AGENTDNA_API_KEY_PROVIDER` + `AGENTDNA_API_KEY` | 否 | 一起设置：deploy/reset 时该 provider（如 `openai`）的推理 key，覆盖 `login` 存的那把。只有 key 没有 provider 会被拒绝 |
| `AGENTIC_API_KEY` | 否 | 旧版的、只用于 compute 的推理 key（deploy/reset）；其他 provider 用 `login` 存的对应 key。其他变量（包括通用的 `API_KEY`）都不会被当作模型 key 读取 |
| `AGENTIC_VERIFIED_FEEDBACK_ADDR` | 否 | 覆盖声誉合约对的地址，用于 `/config` 还没公布它们的 attestor |
| `AGENTIC_FEEDBACK_BATCHER_ADDR` | 否 | 覆盖 FeedbackBatcher 地址，情况同上 |
| `AGENTDNA_LIVE_PROMPT` | 否 | `off`（或 `0`、`false`、`no`）：对话的一轮以普通的流打印，这一轮进行中屏幕上不显示提示符（§5，会话层） |
| `AGENTDNA_INK` | 否 | `off`（或 `0`、`false`、`no`）：会话保留 readline 的提示符行，不用带边框的输入区（§5，会话层） |
| `FORCE_HYPERLINK` | 否 | `1` 或 `0`：已保存文件的路径是否为可点击的 `file://` 链接（OSC 8），不管是什么终端 |

没有 attestor URL 时（既没设置，`login` 也没保存），除 `--help`/`--version`/`help` 外的每条命令都以退出码 3 退出（`MISSING_ATTESTOR_URL`；修复办法是 `login`，或设置该变量）。有 attestor URL 但没有 owner 私钥时，CLI 是**只读**的：`list`（公开层）、`status`、`providers`、`releases`，以及 shell 里的 `hello` 可用；所有需要 owner 签名的操作都被拒绝（`WALLET_REQUIRED`）。设置了 `AGENTDNA_API_KEY` 而没设置 `AGENTDNA_API_KEY_PROVIDER` 时，用到模型 key 的地方会拒绝（退出码 3，`INFERENCE_KEY_REQUIRED`）；shell 照常启动，并在 banner 里说明。

保存在 `~/.config/0g-agentdna/` 下的文件：

| 文件 | 内容 | 权限 |
|---|---|---|
| `config.json` | attestor URL；默认的推理 provider；执行 `/files auto on` 之后的 `filesAuto: "on"` | — |
| `credentials` | owner 私钥 + 按 provider 区分的推理 key（JSON） | 0600 |
| `proofs.json` | 评分票据罐 | 0600 |

旧配置会自动从 `~/.config/0g-agenticid/` 迁移；见[升级说明](../sdk/typescript/MIGRATION.zh.md)。保存的公共 attestor 旧地址（`https://agenticid.0g.ai`、`https://agenticid-testnet.0g.ai`）在下次运行时换成它现在的名字。

## 4. 子命令

### `doctor`

检查部署的每项前提：attestor 可达、RPC、钱包、gas、sandbox 提供方的版本已确认（仅对从 deposit 付费的钱包）、sandbox 预付费余额（≥ 0.1 OG）。**每个未通过的项都打印一行修复办法。** 全部通过则退出码 0；否则退出码 3，错误带**第一个**未通过检查的代码。RPC 取 `AGENTIC_RPC_URL`，没有则取 attestor 的 `/config` 给出的那个；两者都没有时跳过这项检查。钱包那一行说明私钥从哪里来（`saved by login` 或 `from AGENTIC_PRIVATE_KEY`）。只做诊断：ack 和充值的修复办法是交易（需要 gas），在 shell 里运行（`ack`、`deposit <og>`）。

### `status <agent>`

一个 agent 的完整情况：phase、三个坐标（agentId / sealId / agentSeal）、失败原因（`--json` 还带容器的 `url`）。`<agent>` 是十进制 agentId 或 `0x…` sealId，CLI 会在两者之间换算。配置了钱包时，公开列表不给出的失败原因（issue #64）会自动通过 owner 签名的列表取到。

### `list [--mine] [--phase <p>]`

部署列表。公开层带 sealId，已 mint 的行还带 owner 和 agentSeal 地址（mint 之后两者在链上都是公开的）；`--mine` 加上只有 owner 能看的字段（`WHERE owner = $1`：归 agent 所有的下级 agent 不会出现在你自己的 `--mine` 里；嵌套关系只在公开列表里看得到）。结果为空时输出 `[]`，退出码 0；带 agent 参数会被拒绝（`BAD_FLAG`；看单个 agent 用 `status <agent>`）。人读输出显示 AGENTID/PHASE/AGENTSEAL/OWNER/NAME（NAME 在最后，经过清理和截断：owner 控制的名字伪造不了行）；未 mint 的行在 AGENTID 格里显示 sealId 前缀（`0x` + 10 位十六进制，可以直接粘回来用），某行归另一个列出的 agent 所有时，OWNER 格标注 `⇄ #<agentId>`；sealId、url 和完整地址在 `--json` 里。在终端里，表格适应终端宽度：AGENTID、PHASE 和 NAME 总是显示，OWNER、AGENTSEAL 按这个顺序加入，前提是 NAME 至少保留 10 列，并且任何一行都不会到达终端的最后一列；输出到管道时，所有列都显示，NAME 截到 18 个字符。

### `settings <agent> [k=v …]`

读写 agent 的配置文档（用哪个模型思考、思考多深）。

- 不带赋值 → 显示文档；带赋值 → 修改文档
- 键：`provider`、`model`、`thinking`（`low|high|max`）、`others`（不透明的 JSON，原样传给框架自己的旋钮；要加引号：`others='{"a": 1}'`），以及 0g-harness agent 上的 `sealed` / `harness`：某个版本的 sha256（`0x` + 64 位十六进制），写进文档的 `versions`；信任注册表列着这个选择时，agent 就运行它。文档里为其他层保存的选择保持原样，显示为 `versions.<layer>`。在 0g-harness agent 上不带赋值显示时，最后一行说明运行的是哪些版本：没有选择时为 `versions   newest listed (sealed 0x503c5892…, harness 0x0a93d67d…)`，有选择时为 `versions   pinned: sealed 0x…, harness 0x…`（信任注册表已不再列出的选择标为 `(not listed: not run)`；没有选择的层显示它最新的版本）。`settings <agent> versions`（会话里是 `/settings versions`）列出信任注册表里的所有版本，最早的在前，标出最新的版本和已选的版本：也就是 `sealed=` 和 `harness=` 所接受的哈希。`versions` 只能单独使用；它不写入任何内容。两种情况下 `--json` 都在 `listedVersions` 里带这些列表。agent 记录的框架是其他框架时，版本选择在签名前被拒绝
- 赋值**合并**进已存的文档；空值（`thinking=`）清除该字段
- **读和写都要 owner 签名**（文档属于 owner），即都需要 `AGENTIC_PRIVATE_KEY`
- 写入是对刚读到的版本做**比较并交换**：如果其间别的客户端改了文档，写入被拒绝（退出码 3，`SETTINGS_CONFLICT`），**绝不静默覆盖**
- 合并后没有 `model` 的文档在签名前被拒绝（这是容器唯一会直接失败的状态）；设置 model 或 provider 的写入，先对照所选 provider 的目录检查：目录里没有只在 stderr 给出警告，从不拒绝；目录标明不支持工具调用的模型，对靠工具工作的框架（openclaw、prime-agent、0g-harness）的 agent 会被拒绝，和部署向导不提供这类模型一致
- 结果显示 `saved`，并说明运行中的容器已应用还是拒绝了它；agent 没在运行时，它在 agent 启动时生效；推送没到达运行中的 agent 时（attestor 没给出它的地址，或者它没应答），会写明 `NOT applied`，请你再执行一次同样的命令；`--json` 带文档的新 `version`、agent 的 `phase` 以及是否 `pushed`
- 用 `provider=` 切换时，agent 的凭据集里要有新 provider 的模型 key：没有的话，按 `cred <agent> set model` 的方式要 key（先提供本机的 key；`--json` 不提问，用管道传入的 key 或本机的 key），先存进去，再写入并推送文档。镜像早于 cred 模型 key 的 agent，文档照常写入，切换要等用新 provider 的 key 做一次 reset（`pendingReset`）

### `cred <agent> [sub …]` 与 `cred pending|notify|presets`

owner 给 agent 的 sealed 凭据代理用的凭据（`sealed/CREDENTIALS.zh.md`）：agent 在需要密钥的地方写 `[[credential:<name>]]`，sealed 在请求出网时代填，只对允许的域名和位置生效，并在响应里遮盖它。除 `cred presets` 外，每个子命令都要 owner 签名（`AGENTIC_PRIVATE_KEY`）。

| 子命令 | |
|---|---|
| `cred <agent>` / `ls` | 列出已存的条目（从不显示值；凭据集的版本只在 `--json` 里）；登录条目显示运行中的 agent 是否已登录（`logged in <time>`、`not done yet`，agent 没在运行时为 `unknown`）；然后是模型 key，标为 `in use` 或 `kept, not in use`，以及运行中的 agent 用的是哪把 key（`in use: the <provider> key given at create/reset`、`none — add one: …` 或 `unknown`）。|
| `cred <agent> set <name> [k=v …]` | 新增或修改一条。值在管道输入时从 stdin 读取，否则从不回显的输入提示读取；从不从参数读取。在提示处按 Enter 保留已存的值；如果也没给任何选项，什么都不写（`<name> unchanged`）。键：`preset=<name>`（`cred presets`）、`host=a,b`、`header='Name: … {v} …'`、`basic=<user>`、`query=<param>`、`body=<field>`、`path=yes`、`use=inject\|token_only\|sign`、`signer=<json>`（配合 `use=sign`：`sigv4`、`hmac`、`jwt`、`wallet`）、`token=<json>`（换 token 模板）、`writeback=yes\|no`、`reveal=yes\|no`、`expires=<YYYY-MM-DD\|unix>`、`desc=…`。`host=` 替换域名，任何位置键替换位置，其余保持不变。用预设新建条目时，先打印去哪里创建密钥 |
| `cred <agent> set <name> preset=oauth2-refresh\|oauth2-client token_url=… client_id=… api_host=… [client_secret=<entry>] [scope=…]` | refresh token（会轮换并写回）或 client secret，由 sealed 换成 access token；agent 对 `<name>` 执行换 token，在 `api_host` 上把 `[[credential:derived:<name>]]` 当作 Bearer token 使用。给了 `scope=` 就固定；不给时，agent 可以申请 scope |
| `cred <agent> rm <name>` | 删除一条（也去服务商那里吊销）；运行中的 agent 没接收这次删除时会说明（删除在它下次启动时生效） |
| `cred <agent> set model [provider=<id>]` | agent 某个 provider 的模型 key（条目 `model.<provider>`），绑定到 attestor 提供的注册表里这个 provider 的路由。不带 `provider=` 时：用 agent 设置里的 provider；设置里没有，就用唯一持有 key 的那个 provider，否则用 `0g-compute`。本机有这个 provider 的 key（`login` 存的）时，CLI 先问是否用它；回答否会要一把新 key，新 key 随后替换本机那把。本机没有时，输入的 key 保存在本机。用管道传入（脚本）时什么都不问：使用并保存管道传入的 key，没有则用本机的 key。用哪个 provider 的 key 由 agent 的设置决定：CLI 等到运行中的 agent 报告 `in use now`（0g-compute 上的 0g-harness 不用重启，其他框架重启之后），或者说明它是 `kept`，因为设置用的是另一个 provider。本机上次存入（用 `cred set model` 或切换设置时）且仍在集合里的那把 key 不会再写一次：`unchanged model.<provider>`；存入的值是加密给 agent 的，所以从别处或创建时存入的 key 显示为 `changed`。镜像早于 cred 模型 key 的 agent 会被拒绝（先 reset 它） |
| `cred <agent> rm model [provider=<id>]` | 删除一把模型 key；删除正在用的 key 前会先确认。之后，如果创建/重置时给的 key 属于同一个 provider，agent 回到那把 key，否则在有 key 之前调不了模型 |
| `cred <agent> connect <name> [<mcp-url>] [client_id=… client_secret_entry=… scope=a,b]` | 给 agent 连接一个 MCP 服务器：条目是新的或有改动时定义它（在服务器的域名上用 Bearer），打印登录链接，并等待连接完成，在会话里也一样（Ctrl-C，或会话里的 Esc，只停止等待，不停止登录）。已有的连接不给 url（或给它自己的 url 且不带选项）时，按现有定义重新连接，保留它的 client 和 scopes。agent 的镜像还不能登录连接时会说明（`RUNTIME_TOO_OLD`，退出码 3：reset 会把它换到当前镜像），这条命令刚定义的条目会被撤回 |
| `cred <agent> connect <name> site=<domain>[,<domain>…] [remote=yes]` | 用你自己的账号替 agent 登录这些网站：一条网页登录，agent 的浏览器对这些网站的登录状态在重启、换新 sandbox 后都还在（各自包括子域名，以及上级域名为它设下的域 cookie，比如 `app.slack.com` 的 `.slack.com`；最多 8 个；改成别的网站时，已存的登录作废）。条目是新的或有改动时先定义它，再在 agent 的浏览器上发起你的登录。在终端里，会在本机打开一个浏览器（`AGENTIC_BROWSER`，否则依次找 Chrome、Chromium、Edge、Brave；需要 Node 22 或更新），用全新的空配置、不开调试端口停在该网站（开了调试端口的浏览器会告诉登录页它受程序控制，Google 的登录页会拒绝）；你在里面登录后按回车（`q` 加回车：取消）。窗口随即关闭（关闭时把 cookie 写盘），再带调试端口、断开网络短暂打开一次，CLI 读取保存下来的登录状态，任何网站都接触不到这个浏览器（还没有这些网站的登录时，会重新打开给你继续）。CLI 留下这些网站的 cookie 和看起来与登录有关的 localStorage 项（最多 16 KiB；不含密码），加密给 agent，用你的签名交给 sealed：sealed 把登录状态作为你的保存下来，agent 的浏览器装上它，浏览器回到 agent 手里。窗口随后关闭，配置删除（`AGENTIC_BROWSER_KEEP_PROFILE=1` 会保留它，用来排查没传过去的登录；里面有登录状态，查完要删掉）。加 `remote=yes`、用 `--json`、不在终端里或本机找不到浏览器时：agent 的浏览器在待命页上把自己交给你（停在该网站的一个标签页），打印这个链接；你登录后点 Done，浏览器保存登录状态，并清掉这期间别的网站设下的 cookie（身份提供方的）。会等到保存完成，在会话里也一样；登录没有保存就结束时会说明；带 `--json` 时打印待命页链接后就返回。已定义的网页登录：只给名字。agent 的浏览器必须已打开（`others.mcpServers`）；镜像还不支持网页登录时会说明（`RUNTIME_TOO_OLD`） |
| `cred <agent> disconnect <name>` | 服务器支持时，运行中的 agent 请服务器作废这个连接的 token（RFC 7009），并丢掉它们；然后删除条目。服务器无法作废（或 agent 没在运行）时会说明：到该服务那里撤销这个应用的访问权限。运行中的 agent 也没接收这次删除时，会说明 agent 在下次启动前仍持有登录。对连接用 `rm` 效果相同。对网页登录：agent 的浏览器忘掉这个登录（网站那边的会话要你在网站上退出才结束），然后删除条目 |
| `cred <agent> reveal <name> on\|off` | 让 agent 不必每次申请就能自己读取值。条目持有的登录或轮换得到的 token 保留。对签名密钥会被拒绝，签名密钥从不交出。运行中的 agent 没接收这次修改时会说明 |
| `cred <agent> pending` | 等待中的请求：sealed 掌握的事实与 agent 的说法分开显示 |
| `cred <agent> approve\|deny [<id>]` | 对一条请求做决定（给出 id 前缀即可；只有一条请求在等时不用给）；`approve` 签一次性的 EIP-712 批准。agent 申请网页登录（带网站的新增请求）时，`approve` 会加上这个网页登录，agent 再把自己的登录存进去；新增其他凭据或连接的请求，用 `set` / `connect` 来应答（`pending` 会给出每条请求对应的命令） |
| `cred <agent> log [n]` | agent 用凭据做了什么：先是 sealed 保管的推理 key 的使用计数（`×count`，首次 … 最近一次），然后是最近 n 条其他记录。agent 的镜像还没有凭据日志时会说明（`RUNTIME_TOO_OLD`，退出码 3）：reset 会把它换到当前镜像；已停止的 agent 被拒绝（`AGENT_NOT_RUNNING`，退出码 3）：先 `start` 它 |
| `cred pending` | 你名下每个 agent 的待处理数量 |
| `cred notify [<email>\|off]` | agent 等你处理、或凭据快到期时，发邮件到哪里 |
| `cred presets` | 预设：域名、位置、每个密钥去哪里创建、怎样把权限收窄（不需要钱包） |

在 agent 的会话里（`0g-agentdna <agent>`），agent 在等的请求会在提示符处弹出：交出：`[y]` 一次 / `[a]` 总是 / `[n]` 拒绝；新增：`[s]` 现在设置（网页登录：`[s]` 加上它，由 agent 把自己的登录存进去，或 `[c]` 加上它并由你现在登录）；连接：`[c]` 现在连接（打印链接，会话等待连接完成；agent 请求把已有的连接指向另一个服务器时，两者都会显示，只提供 `[n]` 或以后再说：连接的服务器由你自己用 `connect` 修改）；`[Enter]` 留待以后。只有你自己的条目才提供 `[a]` 总是；对已存在条目的新增请求只提供 `[n]` 或以后再说（用 `set` 修改它）。不是会话自己写出的内容，会话都不会带着转义序列或控制字符打印：agent 的回复、活动、错误、任务 id 和结果、日志和参数都以纯文本输出。每个凭据提问都写明它针对哪个条目，并先重置终端（包括颜色）；提问出现之前输入的内容不算作它的回答（一行输入、还没按 Enter 发出的按键，或者提问出现时进来的一行）；会话输出被重定向时，不提供这些提问和输入值的提示（用 `/cred pending` 和 `/cred approve|deny <id>` 应答）；`[c]` 写明连接要用的域名。你回答时会再检查一次定义。回答作为你的下一条消息发给 agent，agent 就能接着做。

写入和 `settings` 一样是比较并交换（退出码 3，`CREDENTIALS_CONFLICT`）。写入存到 attestor，并推给运行中的 agent；agent 没在运行时，在下次启动时生效。

### `operator issue <holder> --agents <id,…> --permissions <name,…> [--expires <days>]`、`operator list`、`operator revoke <id>`、`operator revoke all`

平台代表 owner 在其 agent 上行事所用的委托记录（[delegations.zh.md](./delegations.zh.md)）。三条命令都由 owner 签名（`AGENTIC_PRIVATE_KEY`），都访问 attestor 的 `/delegations` 路由。

| 命令 | 作用 |
|---|---|
| `operator issue <holder> --agents <id,…> --permissions <name,…> [--expires <days>]` | 为平台的钱包 `<holder>` 签发一条 `operator` 记录：owner 做一次 EIP-712 签名，随后记录在 attestor 登记。权限不在 `start` `stop` `status` `session` `logs` `settings` `merge` 之内（绝不包含 `credentials`）或 agent 引用格式不对时，在钱包签名之前就拒绝（退出码 2，`BAD_FLAG`）；列出的 agent 的 agentSeal 地址就是 holder、某个 agent attestor 不认识、或 owner 不是每个列出 agent 的链上 owner 时，拒绝并说明原因。随后 stdout 输出一个 JSON 对象 `{record, signature}`（加 `--json` 时在 `data` 下），交给平台；平台以 `<holder>` 的私钥按 `new AgentDNA({ …, delegation: { record, signature, holderKey } })` 使用 |
| `operator list` | owner 的 `operator` 记录及其状态：`active`、`expired` 或 `revoked`（`--json`：`id`、`holder`、`agents`、`permissions`、`issued_at`、`expires_at`、`state`、`revoked_at`） |
| `operator revoke <id>` | 按记录 id 撤销一条，由 owner 签名，无论 attestor 是否见过它（`operator list` 只显示已注册的）；attestor 未见过的 id 输出“not registered with the attestor; revoked, so it can never act” |
| `operator revoke all` | 撤销你签发的每条 `operator` 记录：`POST /delegations/revoke-all`，体为 `{"owner","kind":"operator"}`，owner 签名 `0GDelegationRevokeAll:<chainId>:<contract>:<owner>:operator:<unix>` |

### `providers`

列出 attestor 注册表里的 provider（支持 `--json`）：id、名称、格式，以及每个 provider 的 key 能付费的网页搜索服务（`webSearch`；没有这个字段时，显示 sealed 使用的那个：`0g-compute` 用 router 的，原生 `openai` 和 `anthropic` 用它们自己的；没有则为 `-`）。0g-harness agent 的 `others.webSearch` 选择搜索服务。`--json` 按发布时的样子打印注册表。发布注册表是运维 API / SDK 的管理操作，由 attestor 的 Tapp owner 授权；不是 CLI 命令。

### `releases`

attestor 的发布通知，最新的在前（`--json`：`{ releases, agents }`）：每个版本的说明（`LANG`/`LC_ALL` 以 `zh` 开头、且该版本有中文说明时显示中文的），以及它替换的镜像和各自过渡期的结束时间。有 `AGENTIC_PRIVATE_KEY` 时，还列出你名下仍在运行被替换镜像的 agent、最晚要 reset 的日期和所处状态（`please move`；`7 days or less left`；`transition period over: its next boot may be refused`）；没有私钥时 `agents` 为 `null`。这样的 agent 会继续运行；在那个日期之前在 shell 里 reset 它（`reset <agent>`），过了那个日期，它的旧镜像可能下架，下次启动可能被拒。

其他每条命令在到时候时，会在输出之后打印一条简短的发布通知：写到 stderr，只在终端里，从不在 `--json` 下，最多等 attestor 1.5 秒。交互 shell 在 banner 之后打印，给出它自己的命令（`reset <agent>`、`releases`）。attestor 不应答时，`releases` 以退出码 3 退出（`ATTESTOR_UNREACHABLE`）。有要迁移的 agent 时：每周一次，最后 7 天及之后每天一次。没有（或没有私钥）时：每个版本一次，在发布后的 30 天内。上次显示的时间按 attestor 和类型（有 agent / 仅消息）记在配置目录的 `release-notice.json` 里。

### `update`

自更新到 attestor 要求的 CLI 版本和 npm `latest` 中较新的那个。设置了 attestor（`AGENTIC_ATTESTOR_URL` 或 `login`）时，它 `GET /config` 的 `cli_latest` 要是合法版本号；比当前版本新时，npm 上还要有这个确切版本（不论 dist-tag）。目标是它和 npm `latest` 中较新的那个（相同时算 attestor 的）。attestor 没应答、没给版本，或给的版本不合法、npm 上没有时，在 stderr 用一行说明，目标是 npm 的 `latest`；读不到 npm 的 `latest` 时，目标是 attestor 的版本（如果它符合条件）。查 npm 最多等 10 秒，查 attestor 最多等 5 秒。当前版本去掉构建元数据后比较（`0.6.0+local` 按 `0.6.0`）。`update` 从不安装更旧的版本：已经等于或高于目标版本的 CLI 报告已是最新。git 检出 / npm link 的安装只报告，不覆盖。`--json` 只报告：`{ name, current, latest, source, attestorUrl, updated, dev, remedy? }`，其中 `latest` 是目标版本，`source` 是 `attestor` 或 `npm`（目标版本来自哪一方），`attestorUrl` 是取用其版本的 attestor（`source` 为 `npm` 时为 `null`），已安装的副本落后时 `remedy` 给出 `npm install -g` 命令。

## 5. 交互 shell

### manager 层（`0g-agentdna>` 提示符）

在终端上（至少 30×12，不在 CI 中，且没有设置 `AGENTDNA_INK=off`），外层的排版与会话层一样。首页单独占一个屏幕（终端之前显示的内容被推进回滚区，从 agent 返回时也一样；回滚记录从不清除）：`0G AgentDNA`、到期的更新提示或发布通知，然后是你的 agent：在跑的排在前面，然后依次是部署中、失败、已停止、离线（在跑的 agent 如果容器超过 7 分钟没有报告，即过了它 5 分钟一次的心跳，列表里显示为 `running · quiet 12 min`，标记变黄；在会话里它的卡片显示 `● running · no report for 12 min`。attestor 要等 15 分钟、并查过它的沙盒后，才把它记为已停止），每组内新的在前（最多 8 个，其余显示为 `… N more — list`）。钱包卡片钉在屏幕底部：钱包和 attestor、sandbox 提供方的版本（`ready`，或 `sandbox provider not acknowledged — ack`）、钱包余额、沙盒预付余额，以及其中还能花的部分（较少时显示为 `(available 3 OG)`，其余是欠费或待扣费用），和按当前在跑的 agent 这部分大约够用多久（一点都不剩时会明说：在你存钱之前，沙盒可能被停掉）、你有几个 agent 在跑，以及需要你处理的事（预付余额不够 2 小时、没有模型 key、更新提示、发布通知）；启动时、每条命令之后、每分钟以及直接按 Enter 时都会重读。你在两条横线之间的 `❯` 处输入；页脚是 `Tab completes · help · Ctrl-O picks an agent`。按 **Ctrl-O**，或输入不带编号的 `use`，会在抽屉里列出你的 agent：↑↓ 选择，Enter 进入，Esc 关闭。输入的词不是命令时，只回一行，并给出最接近的命令（`unknown command: lsit — did you mean \`list\`? · \`help\` lists the commands`）；会话里的 `/命令` 也一样。其他情况下是 banner 和 readline 提示符，提示符里写着 attestor。

banner 写明 attestor、钱包、是否设置了模型 key，以及 sandbox 提供方的版本是否已确认——从 deposit 付费的钱包唯一需要确认的一项（或者哪项读取失败：attestor 没应答、链上读取失败，或 4 秒内没有应答）。到期的更新提示和发布通知打印在它之后。shell 的各行，以及一次性命令在终端上的输出，都在终端宽度处按词换行。在命令提出的提问处（向导的选项、一个金额、一把 key），Tab 不提供 shell 命令，↑ 也调不出命令，回答不进入命令历史；命令运行期间（一笔交易，start、reset、deploy、retry，或等模型 key 被接收、等登录完成），除 Esc 和 Ctrl-C 外的按键都不起作用，命令提出的提问除外：输入的内容不显示，也不留给下一条命令，下一个提示符之前有一行说明（`(what was typed during the wait is not kept — type it again)`）；等待行显示 `Esc stops the wait, not the agent`，Ctrl-C 也能停止等待。正在进行的交易或写入无法停止：这时 Ctrl-C 只说明一次（`(still working — this can't be stopped now)`），并且不计入退出——退出要在提示符处按两次 Ctrl-C。会话里使用 readline 提示符时，`/start`、`/reset` 和 `/topup` 期间同样如此；在带边框的会话视图（见下文）里，这期间输入的内容留在输入框中，可以继续编辑或发送。错误显示为 `error: …`，有修复办法时还有 `→ <remedy>`，给出在这个提示符下输入的命令；未知的词看起来像拼写错误时，给出最接近的命令。

| 命令 | 作用 |
|---|---|
| `list [--all] [--running]` | 你的 agent，在跑的排在前面，然后说明 attestor 上还有几个别人的（`list --all` 列出上面所有的 agent，`*` 标出你的；加 `--running` 只列在跑的，并说明还有几个在跑的不是你的）；列与 `0g-agentdna list` 相同，适应终端宽度（归 agent 所有的 agent 标 `⇄ #<agentId>`；还没有 agentId 的 agent 显示 sealId 前缀） |
| `use [agentId\|sealId]` | 进入 agent 的会话（任何 phase）；不带参数时从你的 agent 里选一个（带边框的视图里用抽屉，否则列出你的 agent）。还没有 agentId 的 agent（仍在 mint，或部署在 mint 之前停下）被拒绝（`AGENT_NOT_READY`，退出码 3）：mint 之后 `list` 会显示它的 agentId，失败的用 `retry <prefix>` 继续 |
| `deploy` | 向导：依次选 provider → 模型；在带边框的视图里每项在抽屉里选（↑↓，Enter 选定，打开时选中默认值；Esc 取消这次部署），其他情况下用列出的编号或名字选（Enter 取默认值；其他输入会重新询问）；异步部署。只 mint 的部署最后给出 agentId 和让它上线的 `reset <id>`。attestor 接受 0G 账户时，向导会问沙盒由谁付钱，并列出两种方式每小时的价格和各自的余额：1）你的 0G 账户，2）存在提供方的 deposit；直接回车沿用上次的方式，那种方式付不了而另一种付得了时就用另一种。选 0G 账户时，先看账户再 mint：钱包背后没有账户，或余额不够，就依次走 `account` 和 `account topup` 的步骤，仍然付不了就结束部署。attestor 接受存储的每月额度时，向导会问每月的美元上限（直接回车等于不给）：给了的话，先 mint，同时开卡，两样都好了再启动容器，所以 agent 从第一次运行起数据就在 0G Storage 上。卡被拒绝，或过了一分钟还没办好，就不再等它：向导说明原因，这一次运行里保存数据要用 agent 自己钱包里的 OG |
| `hello <id> [full]` | 访问任意 agent 的公开 `/hello`：身份和 serve-proof 检查，它的服务每行一个（说明按终端宽度截断），以及它的 owner 路由，按 kind 列在一行里，例如 `owner API (bearer): chat, responses, inbox, …`；`full` 打印每个服务和每条路由的所有字段。配置了钱包时，存下一张评分票据 |
| `call <id> [path] [json-body]` | 调用 agent 注册的公开服务；不带参数的 `call` 列出它的服务；响应会存下票据 |
| `rate <id> [score] [/endpoint]` | 用一张票据在链上评分：**没有交互，就不能评分**；这个 agent 有多张票据时，选要评的那次交互（在带边框的视图里在抽屉里选，其他情况下输编号） |
| `start` / `stop` / `reset` / `retry <id>` | 容器生命周期（owner 签名；链上身份不变）。agent 跑起来之后，`start` 和 `reset` 会像 `deploy` 一样直接进入它的会话（`/back` 返回）；输入来自管道时留在主界面。`start`、`reset`、`retry` 可以带 `pay=0g-account` 或 `pay=deposit`；不带就沿用上次的方式，正在运行的沙盒只能用 `reset` 换付款方。用 0G 账户付的 `start` 和 `reset` 会先像 `deploy` 那样看账户；付不了，agent 就保持原样。`start` 和 `reset` 拒绝仍在部署的 agent，以及还没有 agentId 的 agent（用 `retry` 继续）；新容器一律运行 0g-harness：reset 一个记录在已下线框架（openclaw、hermes、prime-agent）上的 agent 时，会提示这次把它迁到 0g-harness，新容器第一次启动时转换它的数据（`docs/framework-migration.zh.md`）。对没有配置文档的 agent 做 `reset` 时，如果 mint 时 pin 的模型可能已经不在（克隆出的 agent，或之前 provision 过的 agent），会在 reset 的提问之后，先存下默认 pin `provider=0g-compute model=0gm-1.0-35b-a3b`；从未启动过的只 mint 的 agent 保留 mint 时选的模型（部署向导的只 mint 路径也把这个选择存为配置文档）。`start` 和 `reset` 等待自己的结果：attestor 的 worker 接手请求之前显示 `queued`，agent 之前的状态或失败不会结束等待。创建或重置时按 `cred <agent> set model` 的方式要模型 key（0g-compute 上的 0g-harness agent 可以不给：在提示处按 Enter），把它存进 agent 的凭据集，并且在旧镜像还在使用期间，也随请求一起发出；凭据集里已有这个 provider 的 key 时，reset 不要 key，也不随请求发 key。attestor 早于 0.6.0 时，它的镜像可能不读凭据集，reset 会把本机的 key 一起发出（本机没有时会问你要；Enter 跳过，在这里给的 key 也会替换凭据集里那把） |
| `clone` / `transfer` / `grant` / `revoke` / `authorizer` | 克隆、转让、克隆授权管理 |
| `settings <id> [k=v …]` | 与同名子命令语义相同 |
| `cred <id> [sub …]`、`cred pending`、`cred notify` | 与同名子命令语义相同；`login` 打印链接后直接返回，不等待 |
| `balance` / `deposit [og]` / `withdraw [og]` | 预付费账户：余额 + 消耗速率 / 充值 / 退款提取（有时间锁；不带参数时领取全部）。金额是大于 0 的 OG 数，在发起任何交易之前检查（充值还会对照钱包持有的金额）；不带参数的 `deposit` / `withdraw` 会询问金额，没有默认值——回车即取消，并会说明；涉及资金的提问都不会因为直接回车而执行（不带参数的 `withdraw` 提议领取已到期的退款时问 `[y/N]`，deploy/start/reset 之前的余额不足检查也以同样方式询问金额）；`withdraw <og>` 会并入一笔待处理的退款时，先询问，再重启它的时间锁 |
| `account [topup [美元金额] \| allow <天数> \| revoke]` | 替这个钱包付钱的 0G 账户（attestor 的 `/config` 里有 `sandbox_broker` 时才有）：账户 id、余额、已花多少、现在每小时付多少，以及允许 AgentDNA 用它做什么。钱包背后没有账户时，会问是哪种情况：1）有一个用邮箱登录的账户（发验证码到邮箱，再把这个钱包加进去），2）有一个用 Google 或 GitHub 登录的账户（要账户的网页能打开），3）没有（用钱包登录就会开一个，这个钱包从此属于它）；直接回车什么都不开。`topup [美元金额]` 在 Stripe 的页面上刷卡充 $0.50 到 $10,000，等到钱进了账户才结束；Esc 只是不再等，付款照常进行。只有账户的 owner 能充值，所以钱包只是账户的一把访问 key 时，会先问这个账户是不是你的。`allow <天数>`（1 到 366）允许 AgentDNA 创建、启动、停止和删除由这个账户付钱的沙盒；`revoke` 收回许可，已经在运行的会继续运行，直到被停止 |
| `allowance [id] [美元金额] [from=<0G 账户 id>]`、`storage [id]` | 列出你的哪些 agent 把数据放在 0G Storage 上，在每月额度内由 0G 账户付费——每行：id、名字、状态的文字、每月金额、何时结束，只读列表即可。`allowance <id>` 和 `storage <id>` 显示 attestor 的情况：存储账户的 id、每月额度（至多 $1.00；本月已用 $0.12）、已存多少、上限多少、到何时、等待中的 offer 及其 id；没有生效的额度在付费时，还会提示下一步（`give it an allowance from your 0G account: allowance <id> <dollars>`）（没有存储账户时提示：`this agent keeps its data without an allowance — give it one with: allowance <id> <dollars>`）。`allowance <id> <美元金额> [from=…]` 给每月额度或改金额，美元最多两位小数；先说明将做什么，再问一次（`your 0G account pays at most $1.00 a month for the storage of agent 812 — sign in and give it this allowance? [y/N]: `；数据还在旧存储上时，还会写明搬过去后不能再改回用 OG 付费）；**直接回车等于不给**；没有 0G 账户的钱包先走 `account` 的几个选项，说不准有没有账户时，提问里会写明登录会开一个；等待期间显示当前步骤，同一个 0G 账户的有效额度改金额时提示 `changes the amount from $1.00 to $2.00`。数据还在旧存储上的 agent，会在下次启动时把数据搬过来：给了额度（或接受了 offer）之后，CLI 会建议现在就搬并问一次，直接回车等于同意——正在运行的先停再启动，已停止的直接启动；答 `n` 则等它下次启动时再搬，在那之前保存数据要用它自己钱包里的 OG。替别人的 agent 付费的人：用自己的钱包执行 `storage offer <存储账户 id> [美元金额] [from=…]` 得到 offer 的 id，agent 的主人执行 `storage <id> accept <offer id>` 接受（两者都只问一次）。`/config` 没有 `storage` 的 attestor 提示 `this attestor does not take storage allowances`。数据保留多久：付费的人收回额度后，已存的数据还会由对方再付 30 天，之后再保留 30 天没人付费的时间；如果是对方的余额用完，就只有最后这 30 天。再往后数据可能被删除。`AGENTDNA_ACCOUNT_URL` 与 `AGENTDNA_ACCOUNT_DOMAIN` 指定登录所去的账户服务（两个都设或都不设） |
| `ack` | 确认 sandbox 提供方的版本（只有从 deposit 付费才需要；需要时 deploy/start/reset 会自动完成） |
| `login [provider]` | 引导式设置：attestor URL（必填；没设置就一直再问）→ owner 私钥（管理你的 agent 需要它）→ 平台列出的每个 provider 的模型 key（可选；Enter 保留已设的 key，或跳过未设的）→ 新 agent 的默认 provider（多于一个 provider 有 key 时才问）→ 已设置内容的汇总。每个回答保存前都会检查：URL 必须是 `/config` 有应答的 attestor，owner 私钥必须是 64 个十六进制字符（会显示钱包地址）；不对就再问。Ctrl-C 或 Esc 不保存当前这一步；之前完成的步骤保持已保存，取消时会说明是哪些。在模型 key 这一步 attestor 不应答时，按内置的 provider 列表询问。输入 key 时回显 `*`。`login <provider>` 只问这个 provider 的 key。其他各步首先提供的就是这些 key（见 `cred <agent> set model`） |
| `status <id>` / `doctor` / `providers` / `releases` | 即一次性命令，在提示符下运行 |
| `whoami` / `help` / `quit` | `whoami`：attestor、你的钱包、provider（平台列出的每个 provider 一行，`key set` 或 `no key` 表示本机有没有 deploy 能找到的这个 provider 的模型 key（`login` 保存的，或环境变量设置的；从不显示 key 的值），deploy 默认选的那个后面标 `(default)`）、sandbox 提供方的版本是否已确认（deposit 付费方式的那一项），以及预付费余额。`login` 结束时的汇总也显示同样的 provider 行。agent 自己的 key 用 `cred <agent>` 查看（会话里是 `/cred`）。`help` 按分组列出命令；`help <命令>` 打印一条命令的说明，`help all` 打印全部说明，都适应终端宽度（不足 80 列时，每条说明换行显示在命令下方）。在提示符处按 Ctrl-C 会提示再按一次退出；按两次 Ctrl-C，或按 Ctrl-D，退出 |

### 会话层（`agent 286 ›` 提示符）

进入会话时，先完整打印 agent 主会话（`main`；接口上叫 `owner-chat`）的对话，然后是提示符，往上滚就能读到。这次运行 CLI 时已经打开过的会话或任务，再进来只重新读最新的一段并接上，所以切回去很快。对话包括 owner 写的每条消息、agent 写的文字，以及它的工具调用和结果的前几行（harness 加的提示、agent 自己开的轮次不算；旧版 0g-harness 只给每一轮的回答）；某一轮没能回答时，在那条消息后面用红色写明哪里失败（`⏺ the model service failed — try again in a moment`；取自 agent 的活动记录，最新的 200 个失败轮次），排版同下文，从 agent 磁盘上的日志读出，所以重启后还在，重置后没有；最多显示最新的 2000 条，更早的还有时，上方的横线会注明。这需要 0g-harness 和 sealed 都有 `GET /v1/sessions/{id}/messages`：旧运行时，或 agent 不在运行时，只打印一条写着会话名的横线。在带边框的视图里，agent 的卡片钉在输入框上方，位于屏幕底部：名字和 agent 编号、聊天当前所在的会话（`main`，或会话的标题；顶边放不下时先截 agent 名）、状态（`● running`、`● stopped — /start`）、它的钱包（agentSeal 的 gas，用于提交上链）、owner 的沙盒预付余额以及按当前在跑的 agent 大约够用多久（一个都没在跑时按一个算；与外层卡片上的数字相同）、等你处理的数量，以及需要你处理的事，每件一行：连不上 attestor、容器上一次的错误、它上一次的警告上报（例如 `agent data not committed to chain: … insufficient funds …`：agent 照常运行和对话，只是在用 `/topup` 给 agentSeal 充值之前，它的数据上不了链；钱包现在持有的比警告里说的多时，会补充说明警告在 agent 下一次提交时消除）、钱包低于 0.005 OG（有关于这个钱包的警告时合成一行）。余额和警告每分钟重读一次，`/topup` 之后马上重读。切会话时卡片上只有会话名变化；进入另一个 agent（在这里用 `/use <id>`，或先 `/back` 再 `use <id>`）时换成它的卡片，并换一个新屏幕（屏幕上原有的内容被推进回滚区，回滚记录从不清除，往上滚就能看到），聊天进入那个 agent 的主会话。在 readline 的提示符处，卡片改为打印在对话下方：头像旁边是 phase、sealId、agentSeal 的 gas 和警告，然后每件需要你处理的事一行 `⚠`。在终端上，提示符空闲、且 agent 被认为在运行时，CLI 每 30 秒重读一次它的 phase（读一次 attestor；一轮或一条命令进行中不读；读取失败后间隔变长），所以在别处停掉的 agent 大约 30 秒内就会显示出来，不用按键：显示在卡片上（`● stopped — /start`），readline 的提示符处显示为提示符上方的一行（`  phase   stopped — /start`、`  phase   offline — /reset`）。agent 是克隆体、且它的上游有它还没合并的版本时，会有一行提示（`upstream agent 7 has a newer version — type /merge to take it in`）：每个 agent 只读一次链，结果在本次 CLI 运行期间沿用，合并之后重读；从没合并过的克隆体，和它自己铸造时的数据比较（从链的历史状态读取）；读取失败（包括 RPC 不提供历史状态）、上游的克隆策略不允许你合并，或框架不是 0g-harness 时，不提示。

直接输入即可对话。**Esc / Ctrl-C 中断正在进行的这一轮**（所有内置框架都在服务端取消），也会取消 `/start` 或 `/reset` 的等待。在空闲的提示符处按 Esc，停的是你所在位置还在跑的东西：在任务里停它这一轮运行，在其他会话里停那个会话这一轮，在 `main` 里停 agent 正在跑的那一轮。等待期间，在 Ink 视图里输入的文字留在输入框里，按 Enter 会把它排队，等待结束后发出；在 readline 的提示符处（`AGENTDNA_INK=off`），这些文字不保留，CLI 会说明这一点。一条消息可以有多行：粘贴的内容保持为一条消息（显示为已粘贴，随下一次 Enter 发出，无论第一行以什么开头，都不会当作命令执行），以 `\` 结尾的行或 Option/Alt+Enter 会换到新的一行；在行首按 Backspace 会把这一行接到上一行，输入框里有文字时按 Ctrl-C 或 Esc 会清空它，所有行都清空（多行消息上按 Ctrl-U 也一样）。Esc 后放回输入框的文字从不会成为等待中的命令所提问题的回答：提问出现时输入行是空的，这些文字在下一个提示符处回来。在 0g-harness agent 上，agent 工作时你输完的消息会进入主会话正在运行的这一轮：agent 在这一轮下一次调用模型之前读到它（在终端上，CLI 在提示符上方把它显示为 `waiting for the agent: …`，读到后显示 `↳ read by the agent: …`；输出被重定向时，打印 `↳ inserted`，读到后打印 `(read)`），所以它在当前的模型回答或工具调用结束时送达，而不是在一条长命令执行到一半时；如果这一轮先结束，agent 在下一轮回答它（`(the agent finished before reading this — it goes next)`；几条这样的消息可能在同一轮里一起回答），CLI 跟着那一轮显示，在那一轮里按 Enter 同样会插入（`/result <id>` 跟着一个正在运行的轮次显示时也是这样）；如果你没有正在运行的轮次，这条消息作为新消息发出：它显示为 `next turn` 等待，在它那一轮开始时，CLI 在消息下方说明原因（`(the agent wasn't working on anything — sent as a new message)`，或在 agent 自己的任务或提醒运行时显示 `(the agent was busy with its own work — this goes next)`）；空的 Enter 等待下一轮；Esc 停止这一轮，以及本要回答已插入但未读消息的那些轮次；这些消息和排队的消息一起回到输入框，合成一条供编辑（等待中的命令接着单独运行）。哪些插入的消息回来，以停止后 agent 的说法为准：回来的是它丢掉的那些（0g-harness 随这一轮一起丢掉它们）；它在停止前刚读到的，打印为已读；旧版 0g-harness 仍然持有的（它把这些交给下一轮），列在 `(not put back — …)` 下，不放回输入框，所以不会发送两次。一轮进行中单独一行输入的命令从不发给 agent：只读的命令（`/help` `/hello [full]` `/balance` `/activities` `/schedules` `/think` `/inbox [all]` `/notices [all]` `/files [inbox|outbox]` `/sessions [list]` `/tasks [list|all|show <id>]` `/proposals [list|show <id>]` `/steps [id] [full]` `/output <id>` `/agentlog [n]` `/startuplog [n]` `/signatures [n]` `/settings` `/settings versions` `/merge status`）立即运行，输出打印在提示符上方；其他命令等这一轮结束再运行，并说明这一点（`(/settings runs when this turn ends)`）。在 main 以外的会话里，以及在其他框架上，一轮进行中输入的消息等到下一轮。因为模型的输出预算用完、没有文本就结束的一轮（0g-harness 把它标为 `max-tokens`）显示 `no answer: the model's thinking used the whole output budget — ask again or /think high`。失败的一轮用一行说明什么失败了：模型服务（5xx 或 provider 的错误：`the model service failed (glm-5.3 via 0g-compute) — try again in a moment`）、模型过载（429：`the model is overloaded — try again shortly`），否则是错误本身的原文，并给出查看完整错误的 `/agentlog`；指向设置的失败（未知的模型、key、错误的请求），只有连续两次这样失败时，才补充说明通常的原因是刚设置的模型或设置。Option+Enter 需要 Option 键发送 Meta：macOS Terminal 里是 Settings → Profiles → Keyboard → "Use Option as Meta key"；iTerm2 里是 Profiles → Keys → Left Option key: Esc+。其他提问只接受一行：粘贴的多行不算它们的回答，粘贴也不能回答是/否提问或需要签名的提问。管道输入仍是每行一条命令。在命令提出的提问处（一个值、一个金额、一次确认、一个凭据请求），Esc / Ctrl-C 取消这个提问和这条命令；以这种方式取消的凭据请求，以及它之后的请求，都留待以后。在提示符本身处，什么都没输入时，按两次 Ctrl-C 退出一层：从会话回到主界面，从主界面退出程序。以 `/` 开头、指向一个不存在的文件的词（比如拖进来的截图的临时副本）不会当作命令执行：显示 `file not found: <name>`。

在终端上，会话的布局与 Claude Code 的输入区一样（用 Ink 绘制）。最下面，你输入的那一行以 `❯ ` 开头，夹在两条横线之间，下面是页脚：当前可用的按键（会话名在卡片上）。它们始终在屏幕底部：会话的对话从一个新屏幕的顶端开始写，对话比屏幕短时，它和卡片之间是空行（抽屉关闭后空出的地方也是）。终端大小变化后，等它停下 0.2 秒，屏幕重新画一遍：原来的内容推进回滚区，下面重新写出对话的最后一屏，因为终端会按新宽度把已经画好的行重新折行。再往上是 agent 的卡片（见上文），说明 agent 的状况（`● stopped — /start`、`● deploying…`、`● failed — /reset · <last error>`；提示符显示期间会重读：agent 不在运行时每 10 秒一次，运行时每 30 秒一次，所以卡片跟着 phase 变化）。屏幕太矮时卡片缩成一行，连一行都放不下时不显示，这时页脚写明 agent 和它的状态（`agent 286 · main · stopped — /start`）。在这里，空的 Enter 重读 phase，不打印任何内容；在 readline 的提示符处，它把 phase 打印成一行。输入行上方，一轮进行中时，状态行说明 agent 在做什么、怎样停止它：模型思考或写回复时，显示这一轮从 CLI 自己的词表里挑的一个词（`⠹ Splicing… (6m 17s · ↓ 10.9k tokens · Esc to stop)`，这个词用强调色；token 数是模型在这一轮里写出的，在 0g-harness 上每 5 秒从这一轮的步骤里读一次）；工具运行时显示它在做什么（`⠹ running a command… (14s · Esc to stop)`；0g-harness 0.2.1 或更高版本上还写明这次调用的对象：`⠹ running a command: npm test… (14s · Esc to stop)`）；卡片上统计一轮或一条命令进行中到达、要到下一个提示符才打印的通知（`2 notices`；没有卡片时显示在状态行右侧），agent 留下、还没保存的文件则在页脚右侧显示为一个标签（`⇣ 3`；页脚加上 `Ctrl-O files`）；再往上是这一轮中发出、还在等待的消息，每条以 `❯ text` 显示在高亮背景上，标为 `waiting for the agent`（用 Enter 插入：agent 在下一步读到它）或 `next turn`（用 Tab，或等这一轮结束的命令）。其他内容都在更上方滚动，排版与 Claude Code 的对话记录一样，各块之间空一行：你的消息跟在灰色的 `> ` 后面（命令名，如 `/settings`，为粗体青色；在 manager 的提示符处，每一行都是命令）；agent 写的文字跟在 `⏺ ` 后面，其中的 Markdown 按格式显示（标题、列表、引用、代码块（不显示围栏）、按列宽对齐的表格、粗体、斜体、行内代码、带 URL 的链接），正在写的那一行在状态行上方，写完才进入记录；每个工具调用在结果回来后显示为 `⏺ 工具名(作用对象)`（绿色；失败时红色；MCP 工具不带服务器名，如 `browser_navigate`），下面 `⎿` 后是结果的前三行和还剩多少（`… +18 lines`；读文件显示为 `Read 120 lines`），这一轮结束时还没有结果的调用显示 `⎿ (no result)`；命令的输出紧跟在命令下面，第一行在 `⎿` 后面，其余各行缩进五格（以 `error:` 开头的行为红色，以 `⚠` 开头的为黄色）；在提示符处到达的通知（文件已保存、`(nothing was running)`）也这样显示，自成一块。只报工具名、不报结果的框架（openclaw、hermes、prime），仍是每一串工具调用一行暗色的普通文字（`· ran 3 commands, read a file`）。readline 提示符（`AGENTDNA_INK=off`）和管道输出保持 `agent> ` 加原样文字。粘贴或拖进输入框的文件在框里显示为 `[Image #1]`（不是图片的显示为 `[File #2]`；视图开着期间编号一直往上加），消息发出时带的是文件路径；对话记录里这条消息显示占位符，下面一行是文件（`⎿  [Image #1] cat.png`）。手动输入的路径保持原样。你输入的内容留在输入框里，agent 回复期间也可以编辑。Enter 按上文所述发出；**Tab 则把它排队**：它在状态行上方等待，这一轮结束时作为你的下一条消息发出（等下一轮的条目，比如不只是读取的命令，同样在这里等待，到时运行；等待的多条消息合成一条发出，中间隔空行）；用 Esc 停止这一轮时，排队的内容不发出，放回输入框供编辑，合成一条消息，不带空行。**在空的提示符处按 ↑** 把最新排队的条目取回来编辑；没有排队的内容时，↑ 和 ↓ 翻看你之前输入过的内容，只翻以按 ↑ 之前已输入的文字开头的那些（多行的消息整条翻回来，每一行都在）。输入命令时（这里是以 `/` 开头的行；外层提示符处是每一行；已知命令的名字一边输入一边显示为粗体青色），正在输入的词的候选项列在输入框下方，每按一个键都跟着更新；默认不选中任何一项，所以 Enter 执行的是你输入的内容；↑↓ 选择一项，选中一项之后 Tab 和 Shift-Tab 也用来换选，Enter 用它（是完整的词时直接执行这一行；还要接参数的子命令留在输入框里），Esc 关闭列表，直到这一行再有变化；列表显示时，↑↓ 用来在列表里选择，不翻历史。没有选中时按 Tab 和 shell 一样补全（补上候选项共同的部分；只有一个匹配时后面加一个空格），没有可补的内容时选中第一项；一轮进行中也可以。要你输入的密钥显示为 `*`，也不进入 ↑ 的历史。带边框的视图需要至少 30 列、12 行的终端，在 CI 里（设置了 `CI`）不使用；在这些情况下，以及 `ink` 包加载不了、或设置了 `AGENTDNA_INK=off` 时，会话使用 readline 的提示符行：一轮进行中，提示符留在屏幕上并标明这一点（`agent 286 (replying, Esc stops) › `），回复打印在它上方，这一轮中发出的内容显示为 `waiting for the agent: …` 或 `next turn: …`，提示符里统计等你处理的内容（`agent 286 · 2 notices · 1 new file › `）。`AGENTDNA_LIVE_PROMPT=off` 把每一轮按普通的流打印，管道输出总是这样。manager 层（`0g-agentdna>`）保留 readline 的提示符。

agent 把浏览器交给你时（人机验证，或者为了登录、付款交出整个浏览器），会话会在输入框上方（或屏幕上正在进行的那一轮里）为每次交接写一行说明：交出的是什么（整个浏览器时是 agent 写的原因，人机验证时是验证服务和网站）以及链接；这次交接自己的工具结果说你不在页面上，或者结果没有说明、而本次会话还没打开过这个链接时，还会在你的浏览器里打开 standby 页面（`handoff.ts`）。链接在使用期间对每次交接都不变，所以同一个链接上的每次新交接都会再说一次，你不在页面上时也会再打开一次；结果说你已经打开页面的交接只说明、不打开（页面保持打开时，每次新的交接都会在页面上出现并响铃）。交接还在等你时，如果它后来的结果说你不在页面上，会再打开一次页面，每次交接最多一次（`⚑ the agent still waits for you: …`）。agent 只是请你把 standby 页面开着（`browser_owner_link`，还没有交接）时，每个链接只打开一次，你已经打开时不打开。不只是屏幕上这一轮里的交接，agent 任何一轮里的交接都这样处理：任务的、其他会话的，或者 agent 自己发起的一轮（提醒、后台任务的通知）；这时那一行会写明来源（`⚑ the agent needs you (task task-6f1c2d3e): …`）。为此，会话打开期间，agent 运行的轮次（你在当前会话里自己发起的除外）会各自通过自己的事件流跟随：每个这样的轮次在运行期间保持一个请求，不轮询（`taskNotices.ts`）。同时最多跟随 8 个；已经在跟随 8 个时开始或被发现在运行的一轮会排队等待（最多保留最近的 100 个），有跟随结束时再跟随。会话跟随之前就已经在运行的一轮（会话开始时已经在运行的、排队等过的，或者 agent 的事件流在 agent 发出 10 秒以后才送来它开始的消息的：事件流在休眠或断网后重连时，agent 补发的积压事件）会先重放它之前做过的事。重放的内容里，只说明重放结束时（1.5 秒没有新的工具结果）仍在等你的那次交接。在那之前事件流就结束的一轮，按它结束的时间判断：如果事件流在这一轮自己的流送来任何内容之前就报告了它结束，说明它在会话跟随之前就已经结束，算作历史，什么都不说明，也不打开页面；否则它是在跟随期间结束的，重放的内容照上面的方式读取。交接只从 agent 的浏览器读取，也就是名为 `browser` 的 MCP 服务器（`mcp__browser__…`；其他服务器上同名的工具不读），并且只读这个服务自己写的内容：它的交接工具（`browser_handoff`、`browser_wait`、`browser_handoff_status`、`browser_owner_link`）的完整结果，你拿着浏览器期间被暂停的浏览器工具的完整结果（`Paused: …`，以错误结果返回），以及它附在 Playwright 工具结果末尾的那段通知。Playwright 工具结果的其余部分是网页自己的内容（标题、文字、控制台），可能写任何东西。实时事件流只给出结果的前 500 个字符：当这部分在接近结果末尾的位置出现通知的开头时，会话会从这一轮的步骤里读取完整结果（0g-harness `GET /v1/activities/{id}/steps`，最多 65536 个字符），只有结果逐字以这段通知结尾时才采用。在前 500 个字符之后才开始的通知在这里看不到（之后的 `browser_wait` 会说明这次交接），超过步骤所给长度的结果里的通知、没有步骤接口的 agent 上的通知也看不到；网页自己的文字如果恰好像通知那样结束 Playwright 工具的完整结果，会被当作通知。standby 链接只从交接工具和被暂停工具的结果里取，从不从 Playwright 工具的结果里取，也不取可能被实时事件流截断的链接。只打开这个 agent 自己的 standby 页面，不会打开它输出里的其他网址；在看不到浏览器的地方（没有终端、SSH 会话、CI），那一行只给出链接，由你自己打开。

斜杠命令（已对照 `interactive.ts` 核实）：`/hello [full]`（这个 agent 的 `/hello`，精简显示或 `full`，同 `hello <id>`）`/balance` `/allowance [美元金额] [from=…]`（这个 agent 的每月额度，同 `allowance <id>`） `/storage [open|accept <offer id>]`（同 `storage <id>`） `/topup [og]` `/stop` `/start` `/reset` `/settings [k=v …|versions]` `/cred [sub …]`（这个 agent 的凭据，同 `cred <id>`）`/think [low|high|max|default]`（运行中的 0g-harness 0.2.1 或更高版本、且模型支持思考强度时：设置本 CLI 会话从下一条起发出的消息的思考强度，main 和其他会话都适用，不签名，也不重启；`default` 回到保存的强度，`/settings thinking=…` 保存强度，本会话随之改用它；agent 没有采用的强度会在回复下方说明。其他情况下，它写入设置里的 `thinking`：运行中的 agent 重启框架进程来应用，停止的 agent 在下次启动时应用）`/clear`（清空对话；链上跟踪的记忆不受影响，这一点和 `/reset` 不同）`/compact`（框架立即总结对话中较早的部分：0g-harness，以及 openclaw 2026.7.1 或更高版本）`/restart harness|sealed`（0g-harness：就地重启运行时的一层：harness 进程，或 sealed 本身，由 loader 重新启动）`/merge [status]`（0g-harness，克隆体上：合入它的上游（它克隆自的那个 agent）此后的改动，不丢掉这个 agent 自己的改动；见 [clone-merge.zh.md](clone-merge.zh.md)。CLI 先在链上确认这个 agent 是你可以合并的克隆体，然后在运行中的容器上发起一次合并，或跟随已在进行的那次，逐步打印：检查、拉取上游的版本、agent 以任务的形式合并双方都改过的内容（给出任务名，以及它要合并几项、几项原样采用）、应用并上链提交；最后显示合并的总结、`nothing new`，或失败原因。agent 定不下来的项留给你：先保留这个 agent 自己的版本，提交时说明有几项，下次 `/merge` 会再拿出来（进入这个 agent 的会话时也会提示还有几项没定）。任务的提问出现在 `/tasks` 里；任务等你回答时，CLI 停止跟随并给出任务名：`/tasks show <id>` 查看问题，`/tasks input <id> <answer>` 回答。Esc 停止跟随，不停止合并；再次输入 `/merge` 继续跟随。`status`：链上的上游情况（有新版本、已合并它的当前版本，或从未合并，以及上次合并留给你的还有几项）以及容器上最近一次合并）`/sessions [list|new [title]|switch <#|id|title|main>|fork [id]|main]`（0g-harness：owner 的会话，每个是一段独立的对话，共用人设、skills 和记忆；`main` 是默认会话（接口上叫 `owner-chat`）；在带边框的视图里，不带参数的 `/sessions` 打开的列表和不带参数的 `/tasks` 一样（任务和会话放在一起，见下文）；只输 `switch` 会在抽屉里列出各个会话，打开时选中当前所在的会话（标 `here`），并显示各自最后活跃的时间：↑↓ 选择，Enter 切换，Esc 关闭（一轮进行中时改为打印列表）；`list` 打印列表，列表给它们编号，最近活跃的在前，带短 id、状态、最后活跃时间和标题，标题由 harness 取自第一条消息；`switch` 接受这个编号：按这个 CLI 上次显示的列表计数，所以之后新建或用过的会话不会让编号变动；还没显示过列表时，先打印列表，CLI 问过之后再切换（回答 y、n 或直接按 Enter；在一轮进行中输入时，列表立即打印，之后切换时不再提问）；也接受 id 或 id 前缀，或标题里的词；在 `switch ` 之后按 Tab 列出各个会话，带编号和标题；`new` 新开一个并切换过去，`fork` 把当前会话（或 `id` 那个会话）的对话复制到一个新会话并切换过去，`main`（或 `default`）回到主会话；每次切换都换一个新屏幕（旧屏幕被推进回滚区），在同一张卡片下完整打印那个会话的对话，卡片上换成它的名字；之后消息和 Esc 都作用于切换到的会话）`/activities`（0g-harness 上：每个轮次、后台命令和子 agent，id 以短形式显示（`/proposals [list|show <id>|approve <id …>|reject <id>|revert <id>|auto on|off]`（0g-harness：agent 根据雇主任务起草的技能改动，由你审阅；`show` 打印改动、依据的雇主任务和预期效果；`approve` 应用一份，或一起应用几份（要么全部，要么都不），改动和普通的技能修改一样提交上链；`reject` 关闭一份；`revert` 把已应用提案改过的技能恢复原样；`auto on` 打开 `skillProposalsAutoApply`，提案检查通过即应用，它的任务报告会写明 `/proposals revert <id>`；改动插件代码的提案仍要等你审阅；id 可以是能唯一确定提案的开头部分；见 0g-harness 的 `docs/SKILL_PROPOSALS.zh.md`）`/result` 和 `/cancel` 接受能唯一确定的开头部分），以及由谁执行、由谁发起；命令或子 agent 由你的一轮启动时显示 `you`：0g-harness #12 起会指明是哪一轮；更旧的版本上，CLI 把只有你的轮次在运行时启动的那些算作你的）`/tasks [list|all|new [--title "<name>"] <prompt>|show <id>|input <id> [next] <text>|cancel <id>|archive <id>]`（0g-harness：任务，即 agent 在自己的会话和工作区里运行的工作，名字用 `--title` 指定，不指定时取 prompt 的开头；在终端里，`new` 建好任务后直接进入它；直到归档为止。在带边框的视图里，不带参数的 `/tasks`（或 `/sessions`）把任务和会话列在一起，分组显示：等你（◆，写出它的问题）、进行中（●，写出它最后一步，如 `working · browser_navigate example.com`；正在回复的会话也算在这里）、已结束（✓ 完成并写出报告标题，✗ 失败并写出原因，· 已停止）、最近收起的八个任务（▫，已归档：打开后输入就会重新打开它），最后是各个会话；表头写明除收起任务外各组的数量。↑↓ 选择，在等你的那一行按 Enter 直接回答，其他行按 Enter 打开，`a` 确认后归档一个任务，Esc 关闭。任务用起来和会话一样：打开它会显示它的对话、记录和进度清单，它在工作时实时跟随；你输入的内容会发给它；Esc 停掉它这一轮（它等你接着输入，和会话里打断一轮后一样）；它在工作时输入 `/sessions`、`/tasks`、`/use`、`/back` 或 `/quit`，会立即切走，任务照常进行；其他会改东西的命令（`/topup`、`/settings k=v`、`/cancel` 等）也立即执行，执行完接着跟随。任务请求的登录（`seal_credential_request`）会立即拿来问你，并给出登录链接，期间暂停跟随。任务提的问题会自动打开回答框，每个问题只打开一次：你正在看的那个任务立刻打开（回答时暂停跟随，答完继续跟随）；在任何会话里，只要你停在提示符、没在输入，也会打开；Esc 先放着，问题留在卡片上。在会话里，这几个命令会离开正在进行的一轮而不打断它（它在 agent 上继续）。状态行写出这一轮的步数和它启动的子 agent 数；agent 维护的进度清单（`plan_update`，harness 支持时）在任务运行时显示在状态行上方：完成了几步、当前这一步和接下来几步（任务完成或失败后不再显示）；离开一个已完成、没有待回答问题或待办操作的任务时，它会被收起（harness 支持时只是打个标记、不归档：它仍是已完成，它自己设的提醒照常能唤醒它）；给收起的任务写东西会接着做；用 `/tasks archive` 归档的任务不再收到提醒，写东西会重新打开它，下一次运行接着原来的对话、在同一个工作区里做。任务最多同时运行四件，每次运行以一条记录结束：一个问题、一项要你做的操作，或一份报告；`input` 回答或引导一个任务，`next` 让它成为这次运行的下一轮；id 可以是能唯一确定任务的开头部分。`new` 和 `input` 的文字可以写多行（直接粘贴，或在行末加 `\` 接着写），用 `/attach` 加的或拖进来的文件和图片会随它一起发送，和消息一样：图片放在任务里，其他文件上传到 `~/inbox` 并写明名字；agent 版本太旧、任务收不了图片时什么都不发，附件留着。agent 记下一个问题或一项操作时，CLI 立刻打印一次，不管任务处于什么状态（记下之后，这次运行还可以继续工作）：打印在提示符上方，或者打印在屏幕上正在进行的那一轮里，带上标题和回答方法（`◆ task task-6f1c2d3e has a question · … — /answer task-6f1c2d3e · /tasks show task-6f1c2d3e`），终端同时响铃；回答之前，它在带边框的视图里一直显示在输入框上方的 agent 卡片上（`◆ <task> asks you: <headline> — /answer`），普通提示符上也会计数（`1 question for you (/answer)`）；一次运行怎样结束，在下一个提示符处打印一次：一份报告、一次失败，或者 `stopped without a result`（运行结束后处于 idle，或者因 agent 重启而 `interrupted`；CLI 不认识的原因或状态按原样打印）；你自己取消的运行不打印。进入会话时，列出仍未处理的问题和操作（`tasks waiting on you (n):`，最多五条，其余看 `/tasks`）。这些来自会话本来就在跟随的 agent 实时事件流，以及事件流开始时和 agent 重启后读取的任务列表（`taskNotices.ts`）。在其他框架上，不带参数的 `/tasks` 列出本会话的长任务）`/answer [task]`（0g-harness：回答任务在等你回答的事：不带参数时是最早的那个未答问题或待办操作；带任务 id 或能唯一确定它的开头部分时，是那个任务的。先简短显示问题：标题、问题本身和带编号的选项；在带边框的视图里，输入框换成回答框：↑↓ 或 Tab 选择（初始选中推荐项），Enter 回答，`other…` 用你自己的话回答，`?` 打印它为什么问以及背景，`/` 关掉回答框并开始输入命令，Esc 先放着稍后再答；普通提示符下输入选项的编号或 key，或者直接写你自己的话。一个问题有几部分时逐一询问；待办操作回答 `done` 或你自己的话。回答作为一条消息发给任务：`Answer to #<n> (<headline>):`，后面是每部分选的选项及其标签，或你写的话，任务随即继续）`/result [id]`（在 0g-harness 上也包括子 agent 的回答）`/steps [id|task-…] [full]`（0g-harness 0.2.1 或更高版本：一轮对话逐步的经过，默认是本会话最近的一轮，也可以是一个任务的每一轮：每次模型调用的 token 数和耗时，每次工具调用执行了什么、结果的前几行；`full` 打印全部内容）`/output <id>`（0g-harness 0.2.1 或更高版本：`/activities` 里某条后台命令的输出；读取后 agent 仍能读到）`/cancel [id|all]`（停止任务或活动：不带参数时刹停本会话知道的所有进行中的工作，最新的在前；带 id 时只停那一个：任务 id（`task-…`）停掉那个任务的这一轮；任务没在运行时（在等你回答，或者已经结束）会直接说明，并提示用 `/answer` 或 `/tasks archive`。用来刹停比自己的流存活更久的轮次：Esc 只取消当前连接发起的轮次。/result <id> 把一个 id 纳入本会话。在 0g-harness 上，id 可以是 `/tasks` 列出的任何任务，`all` 停止 agent 上正在运行的一切）`/inbox [all]`（0g-harness：agent 主动说的话：后台任务结束、提醒到点；不带参数：未读的，`all`：也包括已读的）`/schedules`（0g-harness：agent 给自己设的提醒）`/attach [path …|clear]`（0g-harness：随你下一条消息或 `/tasks new`/`input` 发送的文件和图片；拖进终端的文件，或粘贴的文件路径，不用这个命令也会随正在输入的消息发送：图片放在消息里，其他文件上传到 `~/inbox` 并在消息里写明名字；只有你的 home 目录、`/Volumes` 和临时目录下的文件才算，放在反引号里的路径保持为文本）`/files [inbox]`（0g-harness：agent 放在 `~/outbox` 里留给你的文件，在带边框的视图里就是 Ctrl-O 打开的抽屉；或带 `inbox` 时你发送的、在它的文件收件箱 `~/inbox` 里的文件，不是消息 `/inbox`；只在容器本地，reset 后丢失）`/download <name> [path]`（0g-harness：把一个文件保存到当前目录或 `path`，从不覆盖已有文件：名字被占用时加 `-1`、`-2`……；agent 留下的文件保存后从 agent 那边删除；`inbox/<name>` 指你发送的某个文件，它会保留；最多 50 MiB）`/agentlog [n]` `/signatures [n]`（0g-harness：agent 以自己的身份签了什么，以及运行时拒绝了什么）`/startuplog [n]` `/use [id]`（从这里换到你的另一个 agent：离开当前会话，在新屏幕上进入那个 agent 的主会话；编号不对时在当前会话里说明；不带参数时在抽屉里选）`/back`（别名 `/unuse`）`/quit`（别名 `/exit`）`/help [命令|all]`（按分组列出命令；一条命令的说明；全部说明）。

命令影响到哪里，决定它怎么确认。`/stop` 和 `/reset` 作用于 agent 的沙盒，也就作用于上面所有的任务和会话轮次：执行前都会先说明有几个正在运行，再问你（y/N）；`/reset` 还会说明还没提交上链的改动会丢失（卡片显示最近的改动还没上链时，会直接说明这些改动会丢），并说明它会要模型 key、清空本窗口的聊天记录。`/restart`、对运行中的 agent 写 `/settings`、`/clear`，也会说明会打断或清掉什么，再问你；`/topup <og>` 写明金额和收款钱包；`/tasks archive`（或列表里的 `a`）说明任务这一轮会停下、任务被收起，直到你再给它写东西。不在终端里（管道）时，这些命令照样打印这几行，然后直接执行。owner 指定了运行 operator 时，沙盒归 operator：`/start`、`/stop`、`/reset` 直接说明这一点，并列出你授予它的权限，不发出会被 attestor 拒绝的请求；`/balance` 和卡片写明沙盒由 operator 付费，不显示你的预付余额，卡片同时列出这些权限（`sandbox paid by operator 0x1234…5678 (start, stop)`）。卡片把两笔钱分开写：`agent wallet …` 支付 agent 提交上链的费用，`prepaid …` 支付沙盒；提交失败时显示 `changes not saved on chain: …`，写明原因和修法（`/topup`，充值后会自己再提交）。Ctrl-T 在"每次工具调用一行"（默认；同一个工具的连续调用合成一行，标 `×N`）和"完整显示"之间切换；不是文字的结果显示成 `[binary N KB]`。进入会话时，列出已经结束但还没看过的任务（`finished, not looked at yet (n)`），卡片上计数（`n tasks finished (/tasks)`），终端标题写明有几个在等你、几个已结束。任务的报告会列出这次运行期间写进 outbox 的文件（`files in the outbox: … — /files saves them`），前提是 harness 会记录它们。

在 0g-harness agent 上，agent 主动说的话（**通知**：后台任务结束、提醒到点）一到就打印在提示符上方（在命令或对话的一轮进行中时，等到下一个提示符），你不在时收到的内容在你进入会话时打印；`/inbox`（或 `/notices`）列出未读的通知，`/inbox all` 列出全部。agent 放在 `~/outbox` 里留给你的**文件**，还在那里时在卡片底部计数（每一轮结束时和每 30 秒检查一次；`⇣ 2`，旁边是 `Ctrl-O files`）。按 **Ctrl-O**（或输入 `/files`）在输入框的位置打开一个抽屉，最新的在前，带大小和时间：↑↓ 选择，Enter 把选中的文件保存到 `~/agentdna/<agentId>/outbox/<name>` 并从 agent 那边删除，Esc 关闭；超过 8 个时在抽屉里滚动。保存后显示 `saved report.pdf → ~/agentdna/286/outbox/report.pdf`；终端支持 OSC 8 超链接时（iTerm2 3.1 及更高版本、WezTerm、VS Code、Ghostty、kitty、Windows Terminal、Konsole、Alacritty，以及 GNOME Terminal 等基于 VTE 的终端；设置了 `FORCE_HYPERLINK=1` 或 `0` 时由它决定），路径是可点击的 `file://` 链接。已有同名的不同文件时从不覆盖（新文件加 `-1`、`-2`……），同一个文件不会保存两次（`~/agentdna/<agentId>/outbox-saved.json` 记录保存过什么），超过 50 MiB 下载上限的文件跳过，并说明这一点。保存下来的文件大小（以及列出了哈希时的哈希）与 outbox 里的一致后，它会从 agent 的 outbox 里删除（`DELETE /v1/files/outbox/<name>`）；运行时没有删除路由的 agent 保留这些文件，由它自己的保留策略清理。`/files auto on` 让会话在终端上运行时自动保存每个新文件，每个同样在保存后从 agent 那边删除，对所有 agent 生效（`/files auto off` 回到抽屉，不带参数的 `/files auto` 显示当前是开还是关）；在 readline 的提示符处，`/files` 列出文件，`/download` 保存一个。agent 记录的框架是其他框架时，`/settings others=…` 拒绝 0g-harness 的开关（`toolJobs`、`subagents`、`schedule`、`maxParallelToolCalls`、`modelImages`、`memoryExtract`、`memoryExtractMinMessages`、`memoryInlineBytes`、`memoryRecall`、`memoryTidy`、`webTools`、`webSearch`、`subagentModels`、`subagentDefault`、`skillProposalsAutoApply`）。它还在签名前检查 `webSearch`、`subagentModels` 和 `subagentDefault` 的格式，并拒绝既不是 agent 的模型、也不在它的 `subagentModels` 里的 `subagentDefault`（各项的作用见 sealed 的 `harness/README.zh.md`）。打开 `subagents` 却没写 `subagentModels` 时，CLI 让你挑选；在会话里输入 `/settings subagents` 可以重新挑。在带边框的视图里是一个抽屉：顶部一行是各个 provider（attestor 列出的 provider，agent 自己用的那家排第一：镜像内置注册表里没有的 provider，比如 Ghast，sealed 通过 attestor 签名的 provider 注册表接上；设置里已有、但 attestor 没列出的 provider 的条目不会带进来，并会说明；←→ 切换），下面是这个 provider 目录里支持工具调用的模型（↑↓ 移动，打字筛选；没有公开目录的 provider，比如 OpenAI、Anthropic，输入模型 id），空格勾选（总共最多 8 个；agent 自己的模型总是可用，不占名额），打开时已勾上主模型同系列的快速版（先找 `<model>-flash`，再找 `<model>-mini`；0g-compute 上找不到时用 `glm-5.3-flash`），Enter 写入（设置里原有的模型，条目原样保留，包括各自指定的凭证），Esc 什么都不写。已经在进行的会话（包括 main）一直用它开始时的那组子模型（运行时每个会话只记一次）：改过的列表只对新会话、任务和 `/clear` 之后的 main 生效，写入后 CLI 会说明。agent 自己以外的 provider 需要一条在它的地址上填入的 owner 凭证（模型 key 条目不能给子 agent 付费）：有合适的就用它（有多条时问用哪条）；没有时 CLI 请你粘贴这家的 API key，存成一条凭证（例如 `openai-subagents`）：有预设就按预设；没有预设（比如 Ghast），就用 provider 注册表里它的地址，加上它的接口格式放 key 的请求头（`Authorization: Bearer`，Anthropic 格式是 `x-api-key`）。在这一步直接按 Enter 就不写入这家的模型，而且写入其余的之前会先问你。没法挑选的地方（命令行直接运行的 `settings`、管道输入）自动填入快速版，并说明这一点。之后主 agent 每开一个子 agent，都在它自己的模型和这些模型之间自行选择。之后改主模型时，这个自动填的条目跟着换（新模型没有快速版时去掉）；owner 自己写的列表（别的模型、带凭证、不止一个、设了 `subagentDefault`）保持原样。

所有 agent 都在 0g-harness 上部署和 reset；对话模型选择器发送 agent 部署行记录的框架。

### 评分票据罐

`proofs.json` 存放 `hello` / `call` 存下的 serve-proof；`rate` 消耗它们。规则：

- 有效期约 1 小时（截止时间由 sealed 服务器设定，在链上强制执行）
- 只能用一次；每个（agent，钱包）组合最多 5 张
- **只有 proof 的 `submitter` 指定的钱包能兑付**：票据罐泄露了，对别人也没用
- owner 不能给自己的 agent 评分

## 6. 退出码

| 退出码 | 含义 | 处理 |
|---|---|---|
| 0 | 成功 | — |
| 1 | 未知错误（包括 NOT_IMPLEMENTED） | 阅读错误信息 |
| 2 | 用法错误（包括未知命令、错误的 flag、错误的 agent 引用、找不到 agent） | 按 `error.code` 区分 |
| 3 | **可修复的前提条件**（缺少 attestor URL、无法连接、需要钱包、`SETTINGS_CONFLICT`、`CREDENTIALS_CONFLICT`、`AGENT_NOT_READY`、`AGENT_NOT_RUNNING`、`RUNTIME_TOO_OLD`……） | 阅读 `error.remedy`，修复后重试 |
| 4 | 超时 | 稍后再查 |
| 5 | 认证 | 停止 |
| 130 | 在一次性命令的提问处取消（Ctrl-C；打印 `cancelled`） | — |

## 7. 示例

```bash
npx @0gfoundation/0g-agentdna                                    # shell：list、deploy、对话……
npx @0gfoundation/0g-agentdna 286                                # 直接进入 agent 286 的会话
npx @0gfoundation/0g-agentdna doctor                             # 部署前检查
npx @0gfoundation/0g-agentdna status 33                          # 一个 agent 的完整情况
npx @0gfoundation/0g-agentdna settings 286                       # 显示配置
npx @0gfoundation/0g-agentdna settings 286 model=glm-5.3 thinking=high   # 修改模型和思考深度
echo "$GITHUB_TOKEN" | npx @0gfoundation/0g-agentdna cred 286 set github preset=github   # 给 agent 一个 GitHub token
npx @0gfoundation/0g-agentdna cred 286 connect linear https://mcp.linear.app/mcp   # 给 agent 连接一个 MCP 服务器
npx @0gfoundation/0g-agentdna list --mine --phase failed --json | jq -r '.data[].sealId'   # 脚本用法
```
