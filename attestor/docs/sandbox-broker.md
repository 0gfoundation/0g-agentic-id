# Attestor: sandboxes paid from a 0G account

Two ways to pay for an agent's sandbox stand side by side:
- **the deposit way**: the owner has a deposit at one sandbox provider (`ATTESTOR_SANDBOX_APP_ID`);
- **the account way**: the owner has a 0G account. The attestor orders the sandbox at the *sandbox broker*, the broker places it with a provider and charges the account by the minute.

Without a broker in the settings only the deposit way exists. Which way a sandbox was bought is a row in `sandbox_placements`; **no row means the deposit way**. A sandbox keeps its way for life: it is started, stopped, looked up and deleted where it was bought. A reset may move an agent from one way to the other.

## Turning it on
1. `ATTESTOR_SANDBOX_BROKER_APP_ID` and `ATTESTOR_SANDBOX_BROKER_URL`, both or neither.
2. `ATTESTOR_SANDBOX_IMAGE_HASHES`, a JSON object of snapshot name to `sha256:<64 hex>`. An order then asks for the image instead of the name, so every provider that offers this image can take it. The hash has to be in AgenticID's `validFrameworkHashes`.
3. The broker's operator puts this attestor's app id into `GRANTEE_APPS`.
4. A provider can take agents only when it serves this attestor's TLS statement (`GET /api/attestor-tls`, its setting `ATTESTOR_APP_ID`). The attestor asks every listed provider and orders only from those that do.

`GET /config` shows `sandbox_broker: {app_id, url, signer}`. `signer` is `null` while the broker cannot be authenticated; the deposit way works meanwhile.

## What an owner needs
- **A 0G account** that the wallet signs in to. This attestor opens none and binds none: that is for the application on top of it. `POST /sandbox-account` tells the wallet which account stands behind it and how it stands (below).
- **A permission at the broker**: one signature that lets this attestor create, start, stop and delete sandboxes for the wallet until a date (`/sandbox-grant` with `way=account`). It can be taken back at any time; running sandboxes go on, and stopping and deleting always works.

The wallet that signed the create is the *payer*. Only the payer starts the sandbox again. Whoever may stop the agent may stop its sandbox.

**A highest price, signed with the create.** Every provider sets its own and may change it at any time, so the payer signs the most the sandbox may cost: `max_hourly_micros`, a whole number in millionths of a US dollar per hour. A create without it is refused before anything is sent. What an agent costs now is shown by `GET /sandbox-offer?snapshot=<name>`: the lowest hourly price among the providers a create could go to, the stopped price of the same one, and how many there are; without `snapshot` it answers this attestor's own. The api checks the listed providers itself, at its start and once a minute, so the first question after a restart does not have to wait for them. How much a running sandbox costs is in its owner's deployment view, in `placement.hourly_micros` and `placement.stopped_hourly_micros` — the price that its create locked for good, `null` when it is not known.

**Which account stands behind a wallet.** `POST /sandbox-account` takes `{"sandbox_envelope": …}`, the wallet's own signed question to the broker: `action` `GET:/v1/account`, `body_sha256` of nothing, `provider` the `signer` of `/config`. The answer is the broker's, status and body: the account, whether the broker orders for it now (`serve`, `reason`), what is left, what runs. 403 `{"error":"unknown_key"}`: this wallet has no 0G account. An application asks this before it asks the wallet to pay that way.

## Tables
| Table | Holds | When its rows are lost |
|---|---|---|
| `sandbox_placements` | which sandbox was bought where, who pays, its public addresses, the price it locked (`hourly_micros`, `stopped_hourly_micros`; both null for a row written before this was known) | the attestor takes the sandbox for one of the deposit way |
| `spent_envelopes` | nonces of the owners' signed messages until they expire (5 minutes) | a message could be used once more |
| `placed_creates` | one note per order, written before the order goes out | a sandbox whose create got no answer is found by nobody |

## Sandboxes that nobody uses
An order whose answer was lost leaves a sandbox that somebody pays for and no agent knows. The worker looks for them: once a minute for every payer with a note older than 10 minutes, and at its start and once a day for everybody who ever paid or owns an agent. It compares the broker's list with the placements, the notes, `runtime_create_results` and the deployments, and deletes at the broker what none of them needs. What it cannot read it leaves alone until the next pass.

A sandbox without a placement is deleted only when it can be the lost answer of a note: same agent, same payer, and the broker took the order on between 2 minutes before and 5 minutes after the note. Any other is left alone and reported as an error.

## Rules for the operator
- **One attestor app has one database**, and the api and the worker share it. A second attestor under the same app id with a database of its own would see the first one's sandboxes as unknown.
- **One attestor in a broker's `GRANTEE_APPS`.** Used nonces are known to one database only.
- **Keep the two broker settings while placements name that broker.** Taken away or changed, those sandboxes cannot be reached: they are neither started, stopped nor deleted, and stay paid for. Stop or reset the agents first.
- **Keep the attestor's own app id while it has open orders.** The broker knows them under this id and shows them to nobody else.
- **After restoring an older database** empty the table `placed_creates` before the worker starts. Its notes are of creates that were under way during the backup, and this database does not know that they succeeded: the worker would take their sandboxes for lost and delete them. Then look for the error in the first row of the next table: those sandboxes were bought after the backup.

## What the log says
| Line | Meaning | What to do |
|---|---|---|
| `this attestor ordered a sandbox its database has never heard of` (error) | an older database was restored, or a second attestor runs under this app id | find out which. When no agent needs the sandbox, its payer deletes it at the broker; the line has the sandbox id and the payer |
| `sandboxes were bought at a broker that is not configured any more` (error, at the worker's start) | the broker's app id was changed or taken away. `agents` run in sandboxes nobody here can reach; `unsettled_creates` got no answer there | put the old one back, or end those agents. For the creates look at that broker's list, then delete the rows of `placed_creates` that name it |
| `nobody can say which agents these sandboxes are of` (warning, once a day) | their provider does not answer the broker, or does not name them, and there is no placement either | nothing while the provider is down. When it stays: the payer deletes them at the broker; the line has the ids |
| `a placement write failed and its sandbox could not be deleted at the broker` | database and broker failed one after the other | nothing: the next pass deletes it. When it stays, look at the database |
| `deleted a sandbox that somebody paid for and no agent used` (warning) | the pass did its work | nothing. Often: creates end without an answer, look at the broker |
| `lost sandboxes could not be looked for or not be deleted` (warning) | the broker or the database did not answer | nothing, it is tried every minute |
| `sandbox broker not authenticated` (warning) | the broker is down, or its app has no node the scan verifies; the way is closed for 30 seconds after a call without an answer whose `GET /healthz` got none either | look at the broker and the scan; the deposit way is not affected |
| `the sandbox broker cannot be verified; stops, deletes and reads go by its last identity` (warning, once when it begins) | no lookup of the broker's app succeeds at the moment. What only ends or reads something goes on by the identity that was verified last, for at most a day; creates, starts, grants and the list of providers answer `sandbox_broker_unavailable`. An attestor that starts now has no last identity: it can do neither | look at the scan. A broker whose app was removed, whose node runs no production image or that names another signer is not used at all, however recent the last verification is |
| `the sandbox state is unknown` (warning) | this agent's provider did not answer in time (`502 provider_unreachable`, a 504, or no answer from a broker that is well). For a minute the pass then leaves the other sandboxes of that provider app alone — one silent provider delays only its own agents; everything a person asks for is still sent | nothing while the provider is down. The row stays; after the minute the pass looks again |

**The price has risen before anybody looked.** A provider may change its price at any time; a create whose answer is `no_provider` with providers left out over `max_hourly` is not the payer's permission's fault. The client shows the price again and the payer signs a new one.

## Codes a client sees
| Status and code | Meaning |
|---|---|
| 402 or 409 `sandbox_grant_missing` with `"way":"account"` and `"action"` | the payer has not given the permission, or it does not name this action |
| 402 `account_refused` with `"reason"` | the 0G account pays for nothing now: `no_funds`, a budget, a closed account, a key that is not usable |
| 409 `not_the_payer` | somebody else pays for this sandbox. A reset onto the own account runs the agent there |
| 409 `wrong_seller` | the message was signed for the other way |
| 400 `bad_request`: "the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again" | the payer signed no highest price. Look at `GET /sandbox-offer` and sign again with `max_hourly_micros` |
| 409 `no_provider`: "the price has risen above the highest you signed for; look at it again and sign" | every provider that offers the image asks more than the signed price. Look at the price again and sign again |
| 503 `sandbox_broker_unavailable` | the broker cannot be reached or takes no requests from this attestor; nothing was changed |

What the broker refuses later, while the worker is at it, stands in the agent's row (`last_provision_error`, see [sandbox-lifecycle.md](sandbox-lifecycle.md)):

| The broker's code | The words in the row |
|---|---|
| 409 `start_under_way` | "another start of this sandbox is still under way; try again in a moment" |
| 409 `stopped_since` | "the sandbox was stopped while this start was on its way; start it again if it should run" |
| 503 `registry_unavailable` | "the sandbox broker cannot look up its providers at the moment; try again later" |
| 503 `account_unavailable` | "the 0G account service does not answer at the moment; try again later" |
| 503 `create_failed` | "no sandbox provider could take the agent just now, and nothing was bought; try again later" |

---

# 认证器：用 0G 账户付款的沙盒

智能体的沙盒有两种付款方式，并存：
- **押金**：主人在某一家沙盒 provider（`ATTESTOR_SANDBOX_APP_ID`）预存了押金；
- **0G 账户**：主人有一个 0G 账户。认证器向 *sandbox broker* 下单，broker 挑一家 provider 开沙盒，按分钟从账户扣钱。

没配置 broker 时只有押金这一种。沙盒是用哪种方式买的，看 `sandbox_placements` 里有没有它的行；**没有行就是押金**。一个沙盒的付款方式终身不变：在哪里买的，就在哪里启动、停止、查询和删除。重置智能体时可以换另一种。

## 开启
1. 设置 `ATTESTOR_SANDBOX_BROKER_APP_ID` 和 `ATTESTOR_SANDBOX_BROKER_URL`，要么都设，要么都不设。
2. 设置 `ATTESTOR_SANDBOX_IMAGE_HASHES`：一个 JSON 对象，快照名 → `sha256:<64 位十六进制>`。下单时就按镜像找，不按名字找，凡是提供这个镜像的 provider 都能接单。这个哈希必须在 AgenticID 的 `validFrameworkHashes` 里。
3. broker 的运营者把本认证器的 app id 加进 `GRANTEE_APPS`。
4. provider 要能转发本认证器的 TLS 声明（`GET /api/attestor-tls`，对应它的设置 `ATTESTOR_APP_ID`），才能承载智能体。认证器会逐家询问，只向能转发的下单。

`GET /config` 里有 `sandbox_broker: {app_id, url, signer}`。broker 暂时认证不了时 `signer` 是 `null`，押金方式照常工作。

## 主人需要什么
- **一个 0G 账户**，并且用这个钱包能登录它。认证器不开户、不绑定，这些由上层应用来做。`POST /sandbox-account` 告诉钱包它背后是哪个账户、账户现在怎么样（见下文）。
- **在 broker 上的一次授权**：签一次名，允许本认证器在某个日期之前替这个钱包创建、启动、停止和删除沙盒（`/sandbox-grant`，`way=account`）。授权随时可以撤回；撤回后正在运行的继续运行，停止和删除始终可用。

签创建请求的钱包是*付款人*。只有付款人能再次启动这个沙盒；凡是有权停止智能体的人，都能停止它的沙盒。

**签一个最高价。** 每家 provider 自己定价，随时可能改，所以付款人要把沙盒最多花多少钱签在请求里：`max_hourly_micros`，整数，单位是百万分之一美元每小时。缺了它，请求在发出之前就被拒绝。智能体现在多少钱，看 `GET /sandbox-offer?snapshot=<名字>`：给出能接单的 provider 里最低的每小时价格、同一家的停用价格、一共有几家；不带 `snapshot` 时看本认证器自己的那一个快照。api 启动时和之后每分钟都会自己把清单上的 provider 查一遍，所以重启后第一个来问价的人不用等。正在运行的沙盒多少钱，在主人的部署详情里：`placement.hourly_micros` 和 `placement.stopped_hourly_micros`，是创建时锁定的价格，查不到时是 `null`。

**钱包背后是哪个账户。** `POST /sandbox-account` 收 `{"sandbox_envelope": …}`，也就是钱包自己签给 broker 的一个问题：`action` 是 `GET:/v1/account`，`body_sha256` 是空内容的哈希，`provider` 是 `/config` 里的 `signer`。回答就是 broker 的回答，状态码和内容都照原样转回：是哪个账户、broker 现在肯不肯替它下单（`serve`、`reason`）、还剩多少、正在运行的有哪些。403 `{"error":"unknown_key"}` 表示这个钱包没有 0G 账户。应用先问这个，再让钱包选这种付款方式。

## 数据表
| 表 | 存什么 | 行丢了会怎样 |
|---|---|---|
| `sandbox_placements` | 沙盒在哪里买的、谁付款、公开地址，以及创建时锁定的价格（`hourly_micros`、`stopped_hourly_micros`；更早写入的行都是空） | 认证器会把它当成押金方式的沙盒 |
| `spent_envelopes` | 已用过的签名消息编号，保留到消息过期（5 分钟） | 同一条消息可能被再用一次 |
| `placed_creates` | 每次下单前先写的一条记录 | 创建没有回音的沙盒就没人找得到 |

## 没人用的沙盒
下单后没收到回音，会留下一个有人付钱、却没有智能体知道的沙盒。worker 会去找：付款人名下有超过 10 分钟的下单记录时，每分钟查一次；启动时和每天再把付过款的人、名下有智能体的人都查一遍。它拿 broker 的清单和上面几张表、`runtime_create_results`、部署记录对比，谁都不需要的就在 broker 上删掉。读不到的先不动，下一轮再看。

没有购买记录的沙盒，只有对得上某一次没回音的下单时才删：同一个智能体、同一个付款人，并且 broker 接单的时间在下单记录之前 2 分钟到之后 5 分钟之间。其他的一律不动，只报错。

## 运维规则
- **一个认证器 app 只用一个数据库**，api 和 worker 共用。用同一个 app id 再起一个带独立数据库的认证器，它会把前一个的沙盒都当成陌生的。
- **一个 broker 的 `GRANTEE_APPS` 里只放一个认证器。** 用过的消息编号只有自己的数据库知道。
- **还有沙盒记在某个 broker 名下时，不要改动或删掉这两个 broker 设置。** 改了之后，那些沙盒既启动不了，也停不掉、删不掉，钱还在扣。先停止或重置这些智能体。
- **还有未结束的订单时，不要改认证器自己的 app id。** broker 按这个 id 记着这些订单，换了 id 就看不到了。
- **恢复了旧备份之后**，先清空 `placed_creates` 表，再启动 worker。表里是备份那一刻正在进行的下单，这个数据库不知道它们后来成功了；不清空的话，worker 会把那些沙盒当成没人要的删掉。然后留意下表第一行的错误：那些沙盒是在备份之后买的。

## 日志怎么看
| 日志 | 含义 | 怎么办 |
|---|---|---|
| `this attestor ordered a sandbox its database has never heard of`（error） | 恢复过旧数据库，或者有第二个认证器在用同一个 app id | 先查清是哪一种。确认没有智能体需要它之后，由付款人在 broker 上删除；日志里有沙盒 id 和付款人 |
| `sandboxes were bought at a broker that is not configured any more`（error，worker 启动时） | broker 的 app id 被改过或删掉了。`agents` 是这里够不着的智能体数，`unsettled_creates` 是在那边没收到回音的下单数 | 改回去，或者先结束那些智能体。没回音的下单：去那个 broker 的清单上看一眼，再删掉 `placed_creates` 里写着它的行 |
| `nobody can say which agents these sandboxes are of`（warning，每天一次） | 沙盒所在的 provider 不回答 broker，或者说不出它们，这里也没有购买记录 | provider 没恢复之前不用管；一直出现就由付款人在 broker 上删除，日志里有沙盒 id |
| `a placement write failed and its sandbox could not be deleted at the broker` | 数据库和 broker 先后出错 | 不用管，下一轮会删掉；一直出现就查数据库 |
| `deleted a sandbox that somebody paid for and no agent used`（warning） | 清理起了作用 | 不用管；经常出现说明创建常常没有回音，去看 broker |
| `lost sandboxes could not be looked for or not be deleted`（warning） | broker 或数据库没回应 | 不用管，每分钟重试 |
| `sandbox broker not authenticated`（warning） | broker 没在运行，或者它的 app 没有通过 scan 验证的节点。一次没有回音的调用、且它的 `GET /healthz` 也没有回音之后，这条路关闭 30 秒 | 查 broker 和 scan；押金方式不受影响 |
| `the sandbox broker cannot be verified; stops, deletes and reads go by its last identity`（warning，开始时记一次） | 现在查不到 broker 的 app。只是停、删、查看的操作，按上次验证过的身份继续，最多一天；新建、启动、授权和 provider 列表回答 `sandbox_broker_unavailable`。这段时间里新启动的认证器没有“上次的身份”，两类都做不了 | 查 scan。broker 的 app 已被移除、节点跑的不是正式镜像、或者它报出了另一个签名地址时，不管上次验证有多近，都不会再用它 |
| `the sandbox state is unknown`（warning） | 这个智能体所在的 provider 没有及时回应（`502 provider_unreachable`、504，或者 broker 本身还活着时它没回音）。接下来一分钟，清理任务不再去看这家的其他沙盒——一家 provider 罢工，只会耽误它自己家的智能体；主人主动发起的请求照发 | provider 恢复前不用管。这一行保持原样，一分钟后再看 |

**价钱涨了，谁都没来得及看。** provider 随时可以改价；创建被拒、错误里 `max_hourly` 排除了 provider 时，不是授权的问题，而是签好的价钱已经不够了。客户端把价钱再看一遍，付款人重新签一个。

## 客户端会看到的错误
| 状态码和错误码 | 含义 |
|---|---|
| 402 或 409 `sandbox_grant_missing`，带 `"way":"account"` 和 `"action"` | 付款人没有授权，或者授权里没有这个动作 |
| 402 `account_refused`，带 `"reason"` | 0G 账户现在付不了款：余额不足、预算用完、账户已关闭、钥匙不可用 |
| 409 `not_the_payer` | 这个沙盒是别人付款的；重置到自己的账户后可以运行 |
| 409 `wrong_seller` | 消息是为另一种付款方式签的 |
| 400 `bad_request`："the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again" | 付款人没有签最高价。先看 `GET /sandbox-offer`，再带上 `max_hourly_micros` 重签 |
| 409 `no_provider`："the price has risen above the highest you signed for; look at it again and sign" | 提供这个镜像的 provider 都比签好的价钱贵。把价钱再看一遍，重新签 |
| 503 `sandbox_broker_unavailable` | broker 连不上，或者不接受本认证器的请求；什么都没有改变 |

有些拒绝是 worker 办到一半时 broker 才给出的，会写在智能体那一行里（`last_provision_error`，见 [sandbox-lifecycle.md](sandbox-lifecycle.md)）：

| broker 的错误码 | 行里写的话 |
|---|---|
| 409 `start_under_way` | "another start of this sandbox is still under way; try again in a moment"（同一个沙盒的另一次启动还没办完，过一会儿再试） |
| 409 `stopped_since` | "the sandbox was stopped while this start was on its way; start it again if it should run"（启动还在路上时沙盒被停了，需要的话再启动一次） |
| 503 `registry_unavailable` | "the sandbox broker cannot look up its providers at the moment; try again later"（broker 暂时查不到 provider 的身份，稍后再试） |
| 503 `account_unavailable` | "the 0G account service does not answer at the moment; try again later"（0G 账户服务暂时没有应答，稍后再试） |
| 503 `create_failed` | "no sandbox provider could take the agent just now, and nothing was bought; try again later"（这会儿没有 provider 接单，什么都没买，稍后再试） |
