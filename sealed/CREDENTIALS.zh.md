# owner 凭据

[English](CREDENTIALS.md)

owner 把第三方凭据（API key、token、refresh token、签名密钥、MCP 服务器的登录）交给 agent，但不交给模型驱动的框架；也让 agent 的浏览器对网站的登录状态在重启后保留（网页登录）。值保存在 sealed 里。agent 在需要密钥的地方写占位符 `[[credential:<名字>]]`，sealed 在请求出网时代填，只对 owner 允许的域名和请求位置生效，并把值从返回内容里去掉。值只有在 owner 允许时才离开 sealed（*交出*）。

各方能看到什么：

| 角色 | 能看到 |
|---|---|
| owner（客户端） | 自己设置的全部内容，以及 operator 的条目（不含值）；agent 的申请和全部使用记录 |
| owner 的运行 operator（客户端） | 自己设置的全部内容；关于自己条目的申请和使用记录 |
| attestor | 签名的各凭据集和定义；值只以加密给 agent 的密文形式出现 |
| sealed | 值，在内存中 |
| 框架 / agent | 名字、域名、位置、占位符；只有交出后才看到值 |

**持有人。** 给 agent 提供密钥的每一方都是一个*持有人*，各有一份自己的凭据集：owner，operator 授权列出 `credentials` 时 owner 的运行 operator（`attestor/OPERATORS.zh.md`），以及 `session` 委托记录的持有者——它以该记录签名请求，读取的是 owner 的那份凭据集（`session` 记录即以 owner 身份行事；见 [ARCHITECTURE.zh.md](ARCHITECTURE.zh.md) §7 与 `docs/delegations.zh.md`）。持有人只签自己的凭据集，只能操作自己的条目：下文说 owner 对条目做的事（登录、断开、对申请的决定），operator 对自己的条目也同样能做，并且只有条目的持有人能做。agent 同样使用 owner 和 operator 的条目；两份凭据集里有同名条目时，以 owner 的为准，operator 的那条跳过。网页登录只属于 owner：agent 只有一个浏览器，在它的待命页上登录等于把整个浏览器交出去，所以 operator 凭据集里的网页登录会被跳过。operator 的换 token 请求得到的派生条目只用默认名字（`derived:<条目>.<字段>`，模板另起名字的条目会被跳过）；派生名字与 owner 的相同时，以 owner 的为准。条目只能引用同一持有人的条目（换 token 请求里的 `{cred:<名字>}` 和 `basic_auth`、登录条目的 `client_secret_entry`、签名器的 `session_token_entry`）：其他持有人的条目在这些地方视为不存在。

## 条目与签名凭据集

条目的**定义**是 JSON，由客户端序列化一次，按原字节计算 hash（`def_hash = keccak256(bytes)`）：

| 字段 | 含义 |
|---|---|
| `v`、`name` | `1`；占位符里使用的名字（`[a-z0-9][a-z0-9._-]{0,62}`；前缀 `derived:` 和 `sealed:` 归 sealed 自己使用） |
| `hosts` | 允许发往的域名；规范化后精确匹配（小写、去掉末尾的点、省略 `:443`） |
| `positions` | 占位符可以出现的位置：`header`（`name`，`template` 中含一个 `{v}`）、`basic`（固定 `username`，值作为密码）、`query`（`param`）、`path`（完整的一段）、`body`（JSON 或表单的顶层 `field`） |
| `use` | `inject`（代填，默认）、`token_only`（只能用于换 token）、`sign`（由 sealed 用来签名的密钥）；模型 key 为 `model`，网页登录为 `browser` |
| `value_hash` | 值的密文的 keccak256；只有登录条目和网页登录为空 |
| `token_request` | 换 token 模板（见下文） |
| `signer` | `use: sign` 时必填：`sigv4`、`hmac`、`jwt` 或 `wallet`（见下文） |
| `mcp` | 登录条目：`url`，需要时还有 `client_id`、`client_secret_entry`、`scopes`（见下文） |
| `browser` | 网页登录：`sites`（见下文） |
| `allow_reveal` | agent 无需每次申请即可读取值 |
| `writeback` | 允许 sealed 把自己获得的值（轮换、登录）存下来供下次启动使用 |
| `expires_at`、`description` | Unix 秒：过期后不再代填、代签、交出，也不用于换 token；给 agent 看的自由文本 |

一个条目是一个值，可以用在多个地方：条目的填写位置对它的每个域名都生效。例如一个 GitHub token，条目同时写上两个域名和两种位置，就既能用于 API（`api.github.com`，`Authorization: Bearer`），也能用于 git（`github.com`，Basic）。预设（CLI 里的 `preset=<名字>`；`cred presets` 列出全部预设及各自的密钥创建地址）是快捷方式，由客户端展开成域名、位置和说明；sealed 看不到预设。

**值**（最大 16 KiB，sealed 获得的值也一样）在客户端用 ECIES 加密给 agent 的 agentSeal 公钥。明文绑定了归属：`{"v":1,"type":"credential","owner","seal_id","chain_id","name","value"}`，其中 `owner` 是这个值所在凭据集的持有人（agent 的链上 owner；operator 的凭据集里是 operator）；绑定到其他持有人、agent、链或名字的值，sealed 一律拒绝，所以一个持有人的密文放进另一个持有人的凭据集里打不开。

每个持有人对自己的整个凭据集签名，EIP-712；凭据集的签名者就是它的持有人：

```
domain   {name: "AgentDNA Credentials", version: "1", chainId, verifyingContract: AgenticID}
CredentialSet(bytes32 sealId,uint64 ownerEpoch,uint64 version,Entry[] entries)
Entry(string name,bytes32 defHash)
```

同一个 digest 在 sealed（`TestDigestVectors`）、attestor 和 SDK 中用同一组向量固定。

- **版本号**：每个持有人的凭据集各有自己的版本号；每次写入为 `version + 1`，在 attestor 处做比较并交换。sealed 为每个持有人按（所有权纪元，版本号）连同凭据集的 digest 记住加载过的最新凭据集（存在状态目录，stop/start 后保留），拒绝更旧的，也拒绝同一（所有权纪元，版本号）下的另一个凭据集；新 owner 的第一个凭据集比前任 owner 的所有凭据集都新。
- **所有权纪元**：agent 最近一次转让所在的区块号。为更早纪元签名的凭据集在各处都被拒绝，以前所有权下的凭据集（包括 operator 的）无法被恢复。转让时 attestor 删除所有持有人的凭据集，sealed 清空所有条目、待办、授权和使用记录，以及它保管的框架推理 key。sealed 每 10 秒查一次链上 owner；交出、换 token、钱包签名、登录之前，如果距上次确认 owner 已超过 10 秒，会先再查一次（查询失败则拒绝）；一旦发现 owner 变了，sealed 就清掉前任 owner 的状态，容器随之关闭（见下一条）。状态被清空时，或 owner 给条目设了新值时，仍在进行的换 token、刷新、登录的结果一概不保留。
- **容器只为启动时的 owner 服务**：一旦链上显示 owner 变了（sealed 每 10 秒查一次，每个 owner 签名的请求也会查；查不到结果或返回零地址都不算 owner），容器就永久关闭。进行中的请求被终止，包括流式输出和已升级的连接；除 `/hello`、`/healthz` 和公开的 `/log`、`/log.html` 之外的路由都返回 423 `owner_changed`；agent 的签名 socket 拒绝签名；状态不再写回链上，正在进行的上传也不提交。框架进程继续运行，但没有凭据，也没有推理 key。前任 owner 和新 owner 都不能再操作这个容器，即使 agent 转回原 owner 也不会重新打开；owner 通过 reset 运行这个 agent。
- **逐条检查**：定义与签名 hash 不符、值与 `value_hash` 不符、或者代理无法使用的条目会被跳过并给出原因，与 owner 条目同名、或 `sigv4` 的 access key id 与 owner 条目相同的 operator 条目也会被跳过；其余条目照常加载。
- **持有人客户端**：每次修改都会重新签名该持有人的整个凭据集，所以 SDK 只在存储的凭据集由当前钱包为这个 agent 按存储的版本号签名、每个定义和存储的值都与签名一致、并且不比这个客户端见过的该持有人最新凭据集旧、也不是同一版本下的另一个凭据集（先比所有权纪元，再比版本号，并比对凭据集的 digest；CLI 把它记在配置目录的 `credential-marks.json` 里，所以同一台机器上跨次运行也成立）时才使用它；否则不读取其中任何内容（`CredentialsUnverifiedError`）。所有权纪元由 attestor 提供：编造一个更晚的纪元会让真实的凭据集显得更旧，这时报错会说明要删除哪条记录（CLI 会给出文件路径）。owner 客户端还会只读地列出 operator 的条目，取自 operator 签名的凭据集。

## agent 如何使用凭据

0g-harness 的 adapter 把 `RuntimeContext.CredentialEnv()` 追加到框架的环境变量，agent 注册的服务也拿到同一组：

| 变量 | 值 |
|---|---|
| `HTTPS_PROXY`、`https_proxy` | `http://agent:<令牌>@127.0.0.1:<端口>`（令牌每次启动生成，放在密码位置） |
| `NO_PROXY`、`no_proxy` | `localhost,127.0.0.1,::1,[::1],0.0.0.0,.localhost`（本机地址的各种写法，Node 的客户端按字面匹配） |
| `SEAL_CRED_PROXY` | `http://127.0.0.1:<端口>/<令牌>`；不认 `HTTPS_PROXY` 的客户端使用显式形式 `$SEAL_CRED_PROXY/https/<host>/<path>` |
| `NODE_EXTRA_CA_CERTS` | `/etc/seal/credential-ca.pem`（只含代理的根证书） |
| `NODE_USE_ENV_PROXY` | `1`：让 Node 的 `fetch` 和 `http`/`https` agent 遵循 `HTTPS_PROXY`，否则 Node 不认它（0g-harness 的 HTTP MCP 客户端、agent 自己的 Node 脚本） |
| `SSL_CERT_FILE`、`CURL_CA_BUNDLE`、`REQUESTS_CA_BUNDLE`、`GIT_SSL_CAINFO`、`AWS_CA_BUNDLE`、`CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` | `/etc/seal/credential-ca-bundle.pem`（系统根证书 + 代理的根证书） |
| `SEAL_CRED_SOCKET` | `/run/seal-cred.sock` |
| `SEAL_CRED_REVEAL_SOCKET` | `/run/seal-cred-reveal.sock` |
| `GIT_CONFIG_SYSTEM` | `/etc/seal/credential-gitconfig`：先包含镜像的 `/etc/gitconfig`，再设置 git 的 credential helper，由 `GET /credentials/git` 应答 |

根证书每次启动生成，私钥只在 sealed 内存中。系统证书库不做改动。

**代理。** 对条目中出现的域名发起的 `CONNECT`，代理用该根证书签发的证书终止 TLS（HTTP/1.1 和 HTTP/2）；其他域名原样转发通道。对终止的请求和显式请求，代理：

- 要求每次启动的令牌；要求 CONNECT 目标、TLS SNI（IP 地址没有 SNI）和 `Host` 三者一致；显式形式中含控制字符、空格或格式字符的域名一律拒绝；同时最多服务 512 个连接（之后的连接等待），所有连接合计同时最多处理 128 个请求，其中 32 个留给只代填 `sealed:` 条目的请求，框架的工具也可以发这类请求（超出时返回 503 `busy` 和 `Retry-After: 1`；CONNECT 通道只算作连接）；终止的连接上最多 16 个并发 HTTP/2 流，请求头最大 64 KiB；连接空闲 2 分钟后关闭，CONNECT 通道或 WebSocket 中继双向 10 分钟没有数据时关闭；
- 拒绝连接私网、回环、链路本地、组播、未指定、NAT64 和元数据地址；不跟随重定向；
- 只在允许的域名和位置代填占位符，否则拒绝整个请求；从不往 `Host`、`Content-Length`、`Transfer-Encoding`、`Cookie`、`Proxy-*` 里填写；
- 只在有条目可以填写请求体字段或需要签名的域名上读取请求体。在这些域名上，代理最多缓冲 64 KiB 用于代填，须在 30 秒内到达（否则返回 408 `bad_request`）；更大的请求体边转发边扫描到结尾，遇到占位符就停止上传（之前的部分已经发往上游），并以 413 `body_too_large` 应答。其他域名的请求体原样转发，其中的占位符文字也原样发出，因为那里没有可以填写的地方；
- 请求体里出现占位符（原样出现，或解开百分号编码、JSON 转义后出现）时，只有满足以下条件才代填：只有一个 `Content-Type`，是 JSON 或表单；占位符原样书写，单独作为某个顶层字段的值；其他情况一律拒绝。表单请求体在代填后必须整体是 url 编码（占位符本身可以原样书写：`token=[[credential:x]]`）。JSON 请求体发出时，其中的 `&` 和 `;` 写成 `\u0026` 和 `\u003b`：JSON 内容不变，按表单解析它的服务器找不到字段分隔符。解开百分号编码后是占位符的路径段会被代填；
- 先设置自己添加的请求头再签名，签名覆盖实际发出的请求；只有 `X-Amz-Date` 与当前时间相差 15 分钟以内、且 `host` 在签名头中时，才对 AWS 已签的请求重签；查询参数里有 `X-Amz-Signature`、`X-Amz-Credential` 或 `X-Amz-Algorithm` 的请求拒绝签名（`sign_failed`）；丢弃上游返回的 `X-Seal-Credential-Filled` 和 `X-Seal-Credential-Error`；
- 要求上游不压缩，响应带任何 `Content-Encoding` 时拒绝；从响应头（名字里含值的响应头整个丢弃，不分大小写）和流式响应体中去掉它持有的每个值，以及本次请求里填进去的每个值和它设置的签名、session token：原文、百分号编码（大小写均可）、常见编码器写法的 JSON 转义（HTML 转义，`+` `'` `=` 和反引号的转义，大小写两种 `\u` 十六进制，非 ASCII 转义，`/` 写作 `\/`）、带引号字符串的转义、三种对齐的 base64；短于 6 字节的值、跨 WebSocket 分片的值、换行的 base64 或 hex 不做遮盖。并尽力把它不持有、但格式常见的 token（GitHub、GitLab、Slack、Stripe、`sk-` 开头的密钥、Hugging Face、Google API key、npm、Notion）替换成 `[[redacted]]`。WebSocket 逐帧读取（每帧载荷最多 1 MiB）并原位遮盖，长度不变，控制帧也一样（ping、pong 的整个载荷，close 帧状态码之后的原因）；设置了 RSV 位的帧会结束中继；`101` 响应和其他响应一样遮盖。sealed 自己往外发的内容（注册的服务、上链数据，见下文）只去掉它持有的值。

代理填写过值的请求，其响应带 `X-Seal-Credential-Filled: <条目名>`：回显请求的服务会把占位符显示回来（值在返回途中被遮住），agent 靠这个响应头区分"填了"和"没填"。没有条目的域名走通道，那里什么都不填，也不报错，响应里不会有这个头。

拒绝时返回 HTTP 错误，带 `X-Seal-Credential-Error: <代码>` 和 JSON 正文 `{code, message}`，其中不含值。代码：`unknown_entry`、`expired`（410）、`busy`（503）、`token_only`、`position_not_allowed`、`host_not_allowed`、`forbidden_header`、`body_too_large`、`private_address`、`bad_request`（请求体未按时到达时为 408）、`bad_target`、`target_mismatch`、`proxy_auth`、`not_allowed`、`sign_failed`、`upstream_error`、`internal`。

**凭据 socket**（`$SEAL_CRED_SOCKET`，属于 agent 用户，JSON）：

| 路由 | |
|---|---|
| `GET /credentials` | 条目列表：`name`、`description`、`source`（`owner`、`operator` 或 `derived`）、`use`、`hosts`、`positions`、`signer`、`expires_at`、`logged_in_at`（登录条目；网页登录为保存登录状态的时间）、`allow_reveal`、`placeholder`（网页登录为空）；owner 还没完成登录的登录条目、还没保存登录状态的网页登录带 `status: awaiting_login`，暂时不能用；网页登录还有 `sites`、`saved_by`（`owner` 或 `agent`）、`renewed_at`（浏览器最近一次更新它的登录状态的时间）和 `login_ended`（owner 上一次在待命页上的登录没保存就结束时，是怎么结束的） |
| `GET /credentials/git?host=` | git helper 的应答：该域名下允许 Basic 的条目的 `username=…` 和 `password=[[credential:…]]`；没有则 404 |
| `POST /credentials/token` | `{name, params}`：执行条目的换 token 模板，返回换出的条目 |
| `POST /credentials/sign` | `{name, personal_sign \| typed_data \| transaction}`：用钱包条目签名 |
| `POST /credentials/request` | `{op: "add" \| "login", name, preset?, url?, site?, reason}`：向 owner 申请（`site`：要新增的网页登录）；202 `{auth_req_id, expires_at}` |
| `POST /credentials/browser` | `{name, state, login?, cleared?, renew?, base?}`：浏览器保存或更新网页登录（见下文）；返回 `GET /credentials` 里那样的条目 |
| `GET /credentials/owner` | `{owner}`：这个 agent 属于谁（sealed 还不知道时返回 503），浏览器借此在自己重启时也不留前一个 owner 的东西 |
| `POST /credentials/browser/handoff` | `{login, url \| ended}`：浏览器用它的待命页链接回应 owner 登录，或说明登录没保存就结束了 |
| `DELETE /credentials/{name}` | 删除换出的条目（owner 的条目由 owner 管理） |
| `GET /events?after=&wait=` | 长轮询：`entry_added`、`entry_removed`、`pending_opened`、`pending_decided`、`cleared`、`writeback_failed`，`browser_login`（`login`、`sites`：要浏览器回应的 owner 登录），以及 `browser_saved`（`login`、`sites`：owner 在自己浏览器里完成的登录，由浏览器装上） |

等待 owner 的申请有上限：同时最多 32 条（超出返回 429 `too_many_requests`），理由最多 512 个字符且只占一行（超出部分截掉；控制字符、格式字符、行分隔符以及普通空格以外的空白字符换成空格），参数最多 4 个、每个最多 512 个字符（`url` 为 2048，且必须是不含 userinfo 的普通 https URL；`site` 只用于新增申请，必须是域名），不能含控制字符、格式字符、行分隔符或普通空格以外的空白字符。这些参数以 agent 的名义展示给 owner；申请的 facts 只包含 sealed 自己知道的事实。sealed 自己发起的申请（需要重新登录）不计入 32 条。

**交出**（`$SEAL_CRED_REVEAL_SOCKET`）：`POST /credentials/reveal {name, reason}`。设置了 `allow_reveal` 时返回 `{value}`。否则返回 403 `authorization_pending` 和 `auth_req_id`；owner 决定后，agent 原样重发请求。403 `access_denied` 表示被拒绝。批准只针对 agent 申请时的那个值：之后换出或轮换得到的 token 需要重新申请。对换出的 token，owner 看到的是它自己的域名、过期时间，以及换取时用的参数。签名密钥（`use: sign`）从不交出（403 `not_allowed`）。登录条目交出的是 access token，不是存储的登录状态。网页登录总是交出它的登录状态，不需要 owner 决定：agent 的浏览器本来就持有它。这个 socket 和上面的 socket 分开，是为了让以另一个用户运行工具的 harness 可以不让工具访问它；两个 socket 都属于 agent 用户，现有框架的工具也以这个用户运行。

**作为工具（0g-harness）。** 对挂载运行时工具的框架（`framework.RuntimeTools`，目前只有 0g-harness），凭据 socket 上除 `/credentials/git`、浏览器自己用的 `/credentials/browser*` 和 `/events` 以外的路由，也是签名 socket 上 MCP 服务器（签名 socket 的 `POST /mcp`）的工具：`seal_credentials`、`seal_credential_token`、`seal_credential_request`、`seal_credential_sign`、`seal_credential_delete`。交出是 `seal_credential_reveal`，由交出 socket 自己提供（它的 `POST /mcp`）。工具经过对应路由执行，回答和拒绝都和路由完全一样。

## 框架的模型 key

框架调用模型用的 key 来自两处之一：

- **凭据集**：owner 或 operator 的凭据集里名为 `model.<provider>`、带 `inference: {provider, route_hash?, registry?}` 的条目（`cred <agent> set model`；两边都有同一家的 key 时以 owner 的为准）。凭据集可以同时存好几家的 key；用哪家由 agent 的设置决定，sealed 取那一家的 key。设置里没写 provider 时，凭据集里只有一家的 key 就用这一家；有好几家就都不用，并在下面的 `issue` 里说明。它的 `use` 是 `model`，模型 key 出现之前的镜像不认识这个值，会跳过这一条。定义里只有这些，别的都不能有（域名、位置、交出、写回、到期、模板、签名方式；带了的条目会被跳过）；值是一行可打印字符。`route_hash` 和 `registry` 对 key 的绑定方式与创建/重置时交的 key 相同：没有这两项，用镜像内置的路由；有这两项，用那一版已接受的注册表里这家服务的路由，sealed 读回并核对后才用这个 key。模型 key 不会进入代理的条目，不会出现在 harness 的列表里，也不能交出。
- **创建/重置时交的 key**（owner 的 `SEAL_SECRET_ENV`，加密给 agentSeal、provision 之后由 sealed 解开；或旧的明文 `API_KEY`）：凭据集里没有设置所选那家的 key 时使用。

owner 推送的模型 key 立即生效。sealed 为框架保管着 key（见下文）并且只有 key 变了（同一家服务、同一路由）时，就地替换，框架不重启；其他情况下，sealed 用新 key 渲染框架的设置并重启框架，和推送设置时一样。不是设置所选那家的 key 只保存，不使用。设置所选的 key 用不了时（删掉了正在用的 key 而这家没有别的 key，或者读不到它绑定的注册表版本），sealed 让框架停下，不让它继续用 owner 已经不选的 key；之后自动重试，间隔逐步拉长到每 10 分钟一次，owner 再推送也会立即应用。每次框架启动前，sealed 先释放它为上一个进程保管的 key，新进程需要时再重新保管。推送设置切换 provider 时，要有新那家的 key 才接受（否则返回 409 `CREDENTIAL_PROVIDER_MISMATCH`）。`GET /_seal/credentials` 说明框架正在用哪个 key（框架换上之后才更新）：`model: {provider, source, value_hash?, issue?, deploy_provider?}`，`source` 为 `credentials`（某个持有人凭据集里的条目，带它的 `holder` 和 `value_hash`）、`deploy`（创建/重置时交的 key）或 `none`；`issue` 说明设置所选的 key 为什么没在用；`deploy_provider` 是创建/重置时交的 key 所属的服务（这个 key 可用时才有），切换到这家服务不需要在凭据集里加 key。owner 的使用记录会记下每次启动加载的模型 key，以及运行期间每次设置或删除（`model`）。

key 的去向：只要 sealed 知道设置里这家服务的地址，就由 sealed 保管——走平台路由的模型（0g-compute）用服务列表里的地址，`openai` 和 `anthropic` 用官方地址（`inference.NativeEndpoint`）：它成为条目 `sealed:inference`，只以 `Authorization: Bearer {v}` 或 `x-api-key: {v}` 填写，只发往那个地址的域名。0g-harness 通过 sealed 的推理路由调用模型，拿到的是占位 key `sealed-inference-route` 和路由地址，因此它和它运行的任何工具都读不到 key。这个条目不能交出。owner 变更时和其他条目一起清掉，之后框架重启也不会再保管它：0g-harness 在没有 key 的情况下启动，直到新 owner reset 这个 agent。adapter 通过 `RuntimeContext.CredHold` 做到这一点。

只有 sealed 不知道地址的服务，0g-harness 才直接拿到 key（`SEAL_MODEL_API_KEY`），它的工具也能读到。

完全没有模型 key 时，0g-harness 照常启动，调模型时失败，直到 owner 设置 key。创建或重置能不能不带 key，由客户端决定：凭据集里没有这家的 key 时，CLI 只允许用 0g-compute 的 0g-harness 不带 key；SDK 只在服务不是 0g-compute、凭据集里也没有这家的 key 时拒绝。

## 换 token 与轮换

`token_request` 是 sealed 执行的模板；agent 看不到请求和响应。

| 字段 | |
|---|---|
| `url`、`encoding` | token 地址；`form`（默认）或 `json` |
| `fields` | 字段 → 模板：`{v}` 是本条目的值，`{cred:<名字>}` 是其他条目的值（`jwt` 条目代表一个现签的令牌；其他签名密钥被拒绝） |
| `basic_auth` | `{username_entry, password_entry}` |
| `params` | agent 可以额外传的参数（如 `scope`）：只能是模板没有设置的字段，模板已设置的字段会被拒绝（403 `not_allowed`）。最多 512 个字符，不能含控制字符、格式字符、行分隔符或普通空格以外的空白字符 |
| `take` | 从响应中取出、存成换出条目的字段：`field`、`name`、`hosts`、`positions`、`expires_in_field`（秒数，数字或数字字符串）；未命名时名为 `derived:<条目>.<字段>`。换出的条目不会晚于来源条目的 `expires_at` 过期 |
| `rotate_field` | 如 `refresh_token`：响应中的新值替换条目的值 |

同一条目的换 token 一次只执行一个。失败时返回 `token_request_failed`，只带 OAuth 错误码；执行期间条目发生变化（见*所有权纪元*）时返回 409 `changed`。模板字段只填写一遍：形如 `{cred:<名字>}` 的值原样发送。登录条目不能带模板。

**在 CLI 里设置。** `preset=oauth2-refresh`（值是 refresh token，会轮换并写回）和 `preset=oauth2-client`（值是 client secret）用 `token_url=`、`client_id=`、`api_host=` 生成标准的 OAuth 2.0 模板，可选 `scope=`（设置了就固定；不设置时 agent 可以传）；refresh token 所属的 client 有 secret 时，再加 `client_secret=<条目>`。agent 对该条目执行 `POST /credentials/token`，然后在 `api_host` 上用 `[[credential:derived:<条目>]]` 作为 Bearer token。其他模板用 `token=<json>` 设置。

**写回。** sealed 自己获得的值（轮换得到的 refresh token、登录结果）加密给 agentSeal 后提交给 attestor，并由 agentSeal 对下面的消息签名：

```
CredentialWriteback.v3:<seal_id>:<holder>:<name>:<binding>:<boot_id>:<keccak256(ciphertext)>
```

（keccak256，不加 EIP-191 前缀；sign socket 签不出这种签名。）binding 表示这个值对应的是什么：有 owner 值的条目为 `value:<value_hash>`，登录条目为 `mcp:<服务器 URL、client_id、client_secret_entry、scopes 的 keccak256>`，网页登录为 `browser:<"browser" 加上排序后的各个网站、每个一行的 keccak256>`。只要条目的 binding 不变，写回就一直有效：owner 修改说明、域名、位置、过期时间或 `allow_reveal`，轮换结果和登录都保留；换了新值或换成另一个登录则失效。写回加密时绑定条目的持有人（明文里的 `owner`），换了人打不开。attestor 只接受来自当前启动的容器、该持有人凭据集中带 `writeback: true` 的条目的写回，并在该持有人的新凭据集里保留它，只要上述条件仍成立；开机时 sealed 对 binding 与定义一致的写回，优先于持有人的值使用。来自较早镜像、不带持有人的 `v2` 消息，attestor 仍然接受，记入 owner 的凭据集。写回失败会在后台重试；重试成功前容器重启，该值丢失。

## 签名密钥

`use: sign` 的条目从不写进请求。

| `signer.method` | 参数 | 用法 |
|---|---|---|
| `sigv4` | `access_key_id`、`region`、`service`、`session_token_entry?` | 请求带 `X-Seal-Sign: <名字>` 时由代理签名；AWS 工具用这个 `access_key_id` 和占位符作为 secret 签过的请求，代理用真值重签（只对条目的域名）。用 aws-sdk-go 签名器的输出做了对照。 |
| `hmac` | `message`（可用 `{method}` `{path}` `{query}` `{body}` `{timestamp}` `{header:<名字>}`）、`header` 或 `param`、`algorithm`（`sha256`、`sha512`、`sha1`）、`encoding`（`hex`、`base64`）、`prefix`、`timestamp_header` | 请求带 `X-Seal-Sign: <名字>` 时由代理签名。 |
| `jwt` | `alg`（`RS256`、`ES256`、`HS256`）、`kid`、`claims`、`ttl`（≤ 86400） | 占位符代表用密钥现签的令牌，可用于请求和换 token 模板（如服务账号的 `jwt-bearer` assertion）。填进请求的现签令牌和值一样会被遮盖，并在过期前一直从上链数据和响应中去掉（最近 256 个）。 |
| `wallet` | — | `POST /credentials/sign`，形状与 sign socket 相同（personal message、EIP-712、交易）；只返回签名。使用记录写明签了什么：交易的链、接收方、金额和函数选择器；typed data 的主类型、domain 名称、链和合约；消息的长度。持有 owner 自己私钥的钱包条目会被跳过：否则 agent 可以以 owner 的身份签名。持有本次启动 operator 授权所指定 operator 私钥的钱包条目同样跳过，无论授权列出哪些权限。 |

## MCP 登录

登录条目有 `mcp.url`，没有 owner 提供的值。

1. owner 发起登录：`POST /_seal/credentials/login {name}`（owner 签名）。
2. sealed 读取 MCP 服务器的受保护资源元数据（RFC 9728，来自 401 的 `WWW-Authenticate` 或 well-known 路径），再读取授权服务器元数据（RFC 8414 或 OpenID）。条目没有给 `client_id` 时，sealed 以 public client 身份动态注册（RFC 7591），然后返回授权链接，链接带 PKCE（S256）、`resource` 和一次性的 `state`。
3. owner 打开链接并同意。浏览器回到 agent 的 `<公开地址>/_seal/oauth/callback`；`state`（10 分钟内有效，只能用一次）把 code 绑定到这次登录。sealed 用只有它持有的 verifier 换取 token。
4. 之后条目在 owner 允许的位置提供 access token（该服务器域名上的 Bearer）。在此之前，`GET /credentials` 列出该条目时带 `status: awaiting_login`；从这时起改为带 `logged_in_at`，agent 的事件里出现 `entry_added`，针对它的 `login` 待办也随之结案。sealed 在过期前一分钟刷新（有效期不到两分钟时在一半处刷新，最早 10 秒后），保存轮换后的 refresh token，并写回登录状态。refresh token 被拒绝时（包括以状态码 200 返回的拒绝），或刷新一直失败时，转为一条给 owner 的 `login` 待办。
5. 断开时，owner 调用 `POST /_seal/credentials/disconnect {name}`：如果授权服务器的元数据给出了 `revocation_endpoint`，sealed 先请它作废 refresh token，再作废 access token（RFC 7009）；无论是否作废成功，sealed 都会丢掉这些 token，条目回到等待登录的状态。如果这期间新的凭据集重新定义或删除了该条目，或者 owner 变了，sealed 什么都不丢，返回 409 `changed`，并说明服务器是否作废了断开开始时持有的 token。之后由客户端删除该条目。CLI 里对应的命令是 `cred <agent> connect` 和 `disconnect`。

agent 在 MCP 配置中给该服务器加请求头 `Authorization: Bearer [[credential:<名字>]]`。

登录条目在凭据集加载时就按登录后的使用方式检查，代理无法使用时跳过。

- **发现。** 元数据只通过 https 读取。受保护资源元数据里的 `resource` 必须指向这个服务器（同一 origin；路径为服务器本身的路径，或按完整路径段计的前缀，RFC 9728 §3.3）；授权服务器元数据中的 `issuer` 与预期不同时不使用（RFC 8414 §3.3）。只有作废地址与 token 地址在同一域名时才使用作废。
- **client secret。** `client_secret_entry` 在每次使用时（换 code、每次刷新、作废）重新读取，不随登录状态保存：它必须已加载、未过期且不是签名密钥；该条目列了域名时，token 地址的域名必须在其中。不再满足时停止刷新，并给 owner 一条 `login` 待办。
- **回跳。** 先检查 `state`。授权服务器的回跳带了 issuer（`iss`，RFC 9207）时，必须是 owner 被引导去的那个服务器；服务器元数据声明总会带上时，必须带；否则不换取 code。
- **顺序。** 同一条目正在刷新时，登录等刷新结束后才完成，所以较新的登录生效。断开只使用登录时保存的作废地址，即使 owner 的客户端中途放弃也会请服务器作废完，并把断开写回，容器重启后登录不会恢复。
- **scope。** 条目没有 `scopes` 时，sealed 申请服务器元数据列出的 scope；owner 在授权页面上能看到。

## 网页登录

网页登录带 `browser: {sites}`、`use: browser` 和 `writeback: true`，不带任何让代理起作用的东西：没有 owner 的值、域名、位置、模板、签名方式或交出设置（否则跳过）；可以有说明和过期时间。网站是至少两段的小写域名（不带协议、端口、路径或通配符），包括它的子域名；1 到 8 个，不能重复。它的值是 agent 的浏览器对这些网站的登录状态，`{"v":1,"type":"browser_login","saved_at","by","state"}`，和所有值一样最多 16 KiB，其中 `state` 是只含这些网站的 `cookies` 和 `origins`（这些网站 https 页面的 localStorage）的 Playwright storage state。每条回写都随每次 `/provision` 的回答下发，sealed 最多读 1 MiB，所以所有回写加起来（加密并 base64 编码后）会超过 384 KiB（`writebackBudget`）时，保存被拒绝（413 `too_large`）：接近上限的登录大约能放 19 个。值加密前不做 HTML 转义。

- **保存。** 浏览器用 `POST /credentials/browser` 保存登录状态：sealed 检查条目、状态和大小，保存并写回。状态里，每个 cookie 都是浏览器会发给所列网站的：域名是所列网站或它下面的主机名；域 cookie（以点开头）也可以是所列网站的上级域名（`app.slack.com` 的 `.slack.com`；不能是公共后缀，比如 `.com`、`.co.uk`、`.github.io`），名字、值、路径和属性都是浏览器能装回去的（SameSite=None 和 `__Secure-` 的 cookie 必须 Secure；`__Host-` 的必须 Secure、只属于该主机、路径为 `/`）；每个 origin 都是所列网站下的 https origin；检查读的字段只按浏览器 JavaScript 的拼写认（`domain` 旁边再有个 `Domain` 会被拒绝）。被拒绝的保存（比如太大）不会用掉它指明的 owner 登录，可以再保存一次。新的登录总比它替换掉的那次晚（两次落在同一秒时晚一秒），所以更新只会对上它更新的那次登录。agent 用同样的方式保存它自己的登录（它自己登录的，比如用它自己的邮箱）；只有结束下面 owner 登录的那次保存，`by` 才是 `owner`（指明的 owner 登录已经结束的保存会被拒绝，409 `login_over`）。owner 拿着浏览器期间，sealed 也接受保存（浏览器本来就是 agent 的）；浏览器自己的 `browser_session_save` 和它的其他工具一样，等交接结束再用。网站改了已保存的登录时（轮换了 token、续了会话），浏览器也会更新它：每 5 分钟和停止前各查一次，免得重启后又拿回网站已经换掉的那份。`renew: true` 加上 `base`（被更新那次登录的 `saved_at`）不算新登录：`saved_at`（登录时间）和 `by` 不变，`renewed_at` 记下更新时间；那次登录必须还在（否则 409 `no_login`，已被更新的登录取代时为 `changed`），在 owner 的日志里只计数、不逐条列出。浏览器不会把登录更新成缺少已保存 cookie 或登录项的状态（网站已经退出登录）：这时保留原来存的登录。
- **owner 登录。** 对网页登录调用 `POST /_seal/credentials/login {name}`，会给浏览器发一个 `browser_login` 事件；浏览器用它的待命页链接回应（`POST /credentials/browser/handoff`），sealed 只接受这个 agent 公开 origin 上的待命页（`/api/browser-live`）链接，并把它作为 `{authorize_url}` 返回给 owner（20 秒内没有浏览器回应，或浏览器现在无法交出自己时返回 503）。owner 在待命页上拿到整个浏览器，停在第一个网站的一个标签页，登录后点 Done；浏览器保存所列网站的登录状态，再关掉这个标签页。不管 owner 登录怎样结束，浏览器都会撤销这期间对别的网站 cookie 的改动（身份提供方的会被清掉）；没有点 Done 就结束时（放弃、超时、期间条目被断开），所有 cookie 都恢复成登录前的样子，包括所列网站的。页面上的 Done 和放弃都会指明是哪一次交接。owner 也可以在自己的电脑上登录：客户端在那台电脑上打开一个浏览器，把它对这些网站的登录状态发到 `POST /_seal/credentials/browser {name, value}`（owner 签名），状态用凭据值的信封加密给这个 agent、绑定该条目，路上谁也读不到；sealed 解开后按保存的规则检查，作为 owner 的保存下来（`by: owner`），结束该条目正在等待的 owner 登录，并发出 `browser_saved`，浏览器收到后装上它，并像点了 Done 一样结束交接。owner 登录等 30 分钟；没保存就结束的登录，浏览器会报告（`login_ended`）。
- **开机。** binding 对得上的写回就是条目的值；断开，或者为别的网站保存的登录，都会让它回到等待登录。浏览器启动时取出每条网页登录，每个新的浏览器上下文都带着它们。
- **断开。** `POST /_seal/credentials/disconnect {name}` 忘掉登录状态、把这一点写回，并发出 `entry_removed`，浏览器收到后删掉这些网站的 cookie；网站那边的会话不会结束（`note` 会说明）。然后客户端删除条目。
- **换 owner。** 收到 `cleared` 时，浏览器结束待命页上的交接，作废链接（下次交接生成新的），忘掉网页登录和只存在当前 sandbox 的登录，并关掉浏览器上下文：新 owner 重置 agent 之前，前一个 owner 的东西一样不留。浏览器会记下它服务的 owner（`GET /credentials/owner`）；如果是在换 owner 之后才启动，就不再提供之前的链接，也不留之前只存在 sandbox 里的登录。
- **它不是什么。** 网页登录从不进入代理、模板或 client secret，也不会从响应里遮盖：浏览器持有它，agent 也就持有它。在待命页上登录时，owner 用的是 agent 运行的浏览器，期间 agent 的浏览器工具暂停只是浏览器服务自己做的：agent 存心的话，能读到 owner 在里面输入的内容。在 owner 自己电脑上登录，密码就留在那台电脑上，登录状态也只交到 sealed 手里。只有允许 agent 像 owner 一样使用的账号才这样交出。

## owner 一侧

agent 上的 owner 路由（`/_seal/*`，经 `:8080`）使用 `X-Auth-Message` / `X-Auth-Signature`（链上现任 owner 的 EIP-191 签名），格式为 `<tag>:0x<sealId>:<unix 秒>[:<sha256(body)>]:<audience>`。签名的 `POST` 只接受一次：在有效时间窗内再次发送同一条消息返回 409。每个请求都把校验时查到的链上 owner 记为 owner，所以新 owner 的第一个请求（包括读取）会先清掉前任 owner 的状态，再返回任何内容；owner 查询被更晚开始的查询超越、且结果是另一个人时，请求返回 503。

**owner 的运行 operator**（`attestor/OPERATORS.zh.md`）在本次启动的 operator 授权列出 `credentials` 时，用自己的钱包签同样的消息和文档：自己凭据集的 EIP-712 签名、`Approval`，以及 tag 为 `0GSealCredentials`、`0GSealCredAudit`、`0GSealCredLogin`、`0GSealCredBrowser`、`0GSealCredDisconnect`、`0GSealCredPending`、`0GSealCredDecide` 的路由（`docs/delegation-permissions.json`，`sealed/ARCHITECTURE.zh.md` §7）。它只能操作自己的凭据集：推送和列出自己的条目，读取关于这些条目的使用记录，看到关于这些条目的申请以及 agent 新增条目的申请，只对自己的条目做决定、登录和断开。operator 授权是 `/provision` 交给本次启动的那一份；只在它的签名者仍是链上实时 owner、且未到 `expires_at` 时有效，到期时 sealed 卸下 operator 的凭据集。新的授权意味着新的一次启动，只有这份授权以 `credentials` 指定该 operator 时，才会加载它的凭据集。owner 能看到所有持有人的条目（每条带 `holder`）、所有申请和全部使用记录，只对自己的条目做决定。

| 路由 | Tag | |
|---|---|---|
| `GET` / `POST /_seal/credentials` | `0GSealCredentials` | 列出已加载条目（owner：所有持有人的，每条带 `holder`；operator：自己的）、签名者凭据集的 `version`，以及当前用的模型 key（`model`，带 `holder`；operator 只在它是自己的 key 时看到）/ 加载签名者自己的签名凭据集（其他持有人签的返回 403 `not_your_set`；更旧的版本返回 409 `stale_version`） |
| `GET /_seal/credentials/pending` | `0GSealCredPending` | 待办：sealed 记录的 `facts` 与 agent 给出的 `reason` 分开展示，并带所涉条目的持有人 `holder`（operator：关于自己条目的申请，以及新增条目的申请） |
| `POST /_seal/credentials/decide` | `0GSealCredDecide` | `{auth_req_id, decision: "once" \| "deny", approval?, signature?}`；条目持有人以外的人做决定返回 403 `invalid_decision` |
| `GET /_seal/credentials/audit?after=` | `0GSealCredAudit` | agent 做了什么（代填、换 token、签名、交出、登录、写回），以及凭据集里哪些条目被跳过、原因是什么，不含值；每条记录带它所涉的持有人 `holder`，operator 只能读到自己的记录。按时间从旧到新，分三份各保留最近 1000 条：代理使用；钱包签名；其余记录（owner 的决定、登录、断开、加载、sealed 自己做的事），所以 agent 能引发的记录不会把 owner 的记录挤掉。从某份里挤出的记录按类（操作、条目、域名、结果）计数，不会不留痕迹地丢掉。agent 可以随意重复的操作（换 token、刷新、写回、失败的签名、预先允许的交出）以及 sealed 自己提供的值（`sealed:` 条目，如框架的推理 key）的成功使用，每类合并为一条记录，带 `count`、`first` 和最近一次的 `ts`；每种操作的每种结果（冒号之前的部分）各有 32 类的额度，再多的只按结果合并计数，所以对一种结果的大量请求只会让这种结果之后的记录变模糊；总数超过 1024 类后，所有操作的新类别都只按结果合并计数。域名和条目名截到有限长度，控制字符和格式字符显示为 `?`，标准 HTTP 方法以外的方法记为 `OTHER`。stop/start 后保留，并记下属于哪个 owner，只为同一个 owner 恢复；启动时读不了的已保存记录原样保留，不会被覆盖 |
| `POST /_seal/credentials/login` | `0GSealCredLogin` | 发起 MCP 登录，或 owner 在 agent 浏览器里对网页登录的登录；返回 `{authorize_url}`（网页登录为浏览器的待命页，只对 owner）；期间条目换了持有人时返回 409 `changed` |
| `POST /_seal/credentials/browser` | `0GSealCredBrowser` | owner 自己浏览器里对网页登录的登录：`{name, value}`，状态加密给 agent（见网页登录）；返回 `GET` 列出的该条目。只对 owner（其他人返回 404） |
| `POST /_seal/credentials/disconnect` | `0GSealCredDisconnect` | 结束 MCP 登录：服务器支持时请它作废 token，并丢掉 token（网页登录：忘掉登录状态）；返回 `{revoked, note}`，期间条目变了时返回 409 `{code: "changed", message, revoked, note}` |
| `GET /_seal/oauth/callback` | 无 | 登录后浏览器的回跳 |

**授权。** "只允许这一次"是申请所涉条目的持有人签的 EIP-712 `Approval(bytes32 sealId,bytes32 bootId,bytes32 authReqId,bytes32 requestDigest,uint64 expiresAt)`（同一个 domain），绑定本次启动、这条申请及其摘要，只能使用一次（SDK 给 1 小时，不超过申请本身的过期时间）。sealed 只对仍在等待的申请接受决定，所以用过之后再次提交的批准会被拒绝。待办保留 72 小时，容器重启后丢失，agent 重新申请即可。新增凭据和登录的申请，通过实际去新增、去登录来应答；新增条目的申请还不涉及任何人的条目，owner 或 operator 都可以拒绝。不表态即视为不允许。

**attestor 路由**（owner 消息为 EIP-191，operator 按 `docs/delegation-permissions.json` `attestor_routes` 中的权限签同样的消息；见 `attestor/README.zh.md` 和 `attestor/OPERATORS.zh.md`）：

| 路由 | 消息 | |
|---|---|---|
| `GET` / `POST /credentials` | `AgenticID.Credentials.v1:0x<seal>:<ts>:<base version>[:<sha256(body)>]` | 读取 / 比较并交换写入签名者自己的凭据集（写入的凭据集必须由请求的签名者签名）；写入时保留仍在凭据集中、带 `writeback: true` 的条目的写回。owner 读取时还会返回 `others`：当前 operator 授权以 `credentials` 指定 operator 时，operator 的凭据集 |
| `POST /credentials/writeback` | agentSeal 签名（见上文） | `{seal_id, name, holder, writeback}`，只接受当前启动的容器 |
| `GET /credentials/pending` | `AgenticID.CredentialsPending.v1:<owner>:<ts>` | 签名者名下所有 agent，以及当前 operator 授权以 `credentials` 指定签名者的所有 agent 的待办数量 |
| `GET` / `POST /credentials/notify` | `AgenticID.CredentialsNotify.v1:<地址>:<ts>[:<sha256(body)>]` | 签名钱包自己的通知地址：owner 的，或 operator 为它运行的 agent 登记的（`attestor/OPERATORS.zh.md`） |

`/provision` 在每次启动时交给容器 `{document, owner_epoch, others}`，用 ECIES 加密给容器：`document` 是 owner 的凭据集，`others` 是当前 operator 授权以 `credentials` 指定的 operator 的凭据集，各自带写回。状态上报（`StatusReport.v3`）带待办数量，即所有持有人的待办总数；数量上升时，attestor 给 owner 的地址发邮件（每个 agent 在 `ATTESTOR_NOTIFY_COOLDOWN_SECONDS` 内最多一封），只写明是哪个 agent、有几条，不包含 agent 写的内容。每小时检查一次，在 owner 凭据集里的条目到 `expires_at` 前一周提醒 owner。

SDK 为 `ag.credentials`（`sdk/typescript/src/Credentials.ts`）；CLI 为 `0g-agentdna cred`（`docs/cli-reference.zh.md`）。

## 范围之外

- **响应与上链数据。** 经 `:8080` 转发的 HTTP 响应（已注册的服务、框架路由、事件流、`/hello` 的服务列表）在计算 serve-proof 之前去掉 sealed 持有的每个值（名字里含值的响应头整个丢弃，不分大小写）；对升级请求返回的非 `101` 响应和其他响应一样处理（trailer 也一样），接受了的 WebSocket 升级原样转发。框架对压缩上下文（`/_seal/compact`）的说明，在 owner 或公开日志看到之前也会去掉这些值。模型分段流式输出的值，在整段读取时会被去掉（保存的回复，`GET /v1/responses/{id}`），在流式输出的各段中不会。sealed 上链的内容同样去掉这些值（leaf 角色、manifest 中的文件、目录归档里的文件），所有框架都一样；之后，sealed 不持有但格式可识别的秘密，在上链的副本里换成 `[redacted:<类型>]`，不论是否持有凭据：PEM 私钥块，代理在响应里遮盖的 token 格式（GitHub、GitLab、Slack、Stripe、`sk-` 密钥、Google、Hugging Face、Notion、npm）以及 AWS access key id，JWT，紧挨着表明它是密钥的词的 64 位十六进制值（单独的哈希不算），以及 BIP39 助记词（12 个以上词表中的词，通过校验和或前面有表明它是助记词的词）。只处理文本：含 NUL 字节或不是合法 UTF-8 的文件按原样上链。磁盘上的文件保留 agent 写的内容，所以 reset 后恢复的是替换后的内容。漂移判断也基于去掉之后的内容。从 sealed 删除的值（新凭据集不再包含、owner 变更）仍会被去掉，但不再代填，直到 sealed 重启（owner 条目和 sealed 条目的最近 1024 个值，另外换出条目的最近 1024 个值；每个名字最多 32 个）。
- **不经过代理的工具。** 不认 `HTTPS_PROXY` 或钉死证书的工具会带着占位符直连目标并失败；可以改用显式形式，或使用交出的值。
- **普通 API 返回的 token。** 普通 API 调用（不是换 token）返回的 token 原样到达 agent；如果它属于代理遮盖的常见格式，agent 拿到的是 `[[redacted]]`，无法使用，要拿这类 token 需用换 token。
- **不限制用途。** 在密钥本身的权限范围内，agent 可以做任何事，包括派生新密钥、用签名条目签任意内容。
- **持有人给的，agent 都用。** agent 使用 operator 的条目和使用 owner 的条目一样，所以驱动 agent 的人（owner、持有 `session` 的 operator）都能让它在条目允许的域名和位置上使用任何条目，并读取允许交出的值；任何持有人都读不到别人其他的值，也改不了别人的条目。operator 应只给权限和额度有限的密钥。
- **reset 之后的回滚。** sealed 在 stop/start 后拒绝更低的凭据集版本，但 reset 或新建 sandbox 之后，依赖 attestor 提供最新的凭据集。删除密钥时，也要在服务商那边吊销。
- **所有权纪元来自 attestor。** owner 客户端按 attestor 报告的纪元签名凭据集，sealed 接收推送的凭据集时不检查纪元。编造的更晚纪元一旦被签名并加载，真实的凭据集就会显得更旧：在 agent 上直到 reset，在 owner 的机器上直到删除那条记录。
- **其他通道。** 非 HTTP 协议需要交出值；网页登录的状态属于 agent 的浏览器（见上文）；响应遮盖是尽力而为。
- **交给 agent 的东西会随 agent 转让。** 前任 owner 交给 agent 的值，以及 agent 写进记忆或文件的内容，可能已在提交上链的 agent 状态里，转让时随 agent 一起交给新 owner。
- **框架自己的流量。** 框架的环境变量里也有 `HTTPS_PROXY`。没有条目的域名原样转发通道，但代理拒绝连接私网地址，所以 HTTP 客户端遵循 `HTTPS_PROXY` 的框架，经 HTTPS 连不上私网地址上的模型（或其他服务）。0g-harness 的 Node 客户端遵循它（`NODE_USE_ENV_PROXY`）；它调模型和联网搜索走的是 sealed 在 `http://127.0.0.1` 上的推理路由，不经过代理。经代理的 WebSocket 或长时间的事件流，双向 10 分钟没有流量就会被关闭。
