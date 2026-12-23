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
- **A 0G account** with the wallet as one of its keys.
- **A permission at the broker**: one signature that lets this attestor create, start, stop and delete sandboxes for the wallet until a date (`/sandbox-grant` with `way=account`). It can be taken back at any time; running sandboxes go on, and stopping and deleting always works.

The wallet that signed the create is the *payer*. Only the payer starts the sandbox again. Whoever may stop the agent may stop its sandbox.

## Tables
| Table | Holds | When its rows are lost |
|---|---|---|
| `sandbox_placements` | which sandbox was bought where, who pays, its public addresses | the attestor takes the sandbox for one of the deposit way |
| `spent_envelopes` | nonces of the owners' signed messages until they expire (5 minutes) | a message could be used once more |
| `placed_creates` | one note per order, written before the order goes out | a sandbox whose create got no answer is found by nobody |

## Sandboxes that nobody uses
An order whose answer was lost leaves a sandbox that somebody pays for and no agent knows. The worker looks for them: once a minute for every payer with a note older than 10 minutes, and at its start and once a day for every payer. It compares the broker's list with the placements, the notes, `runtime_create_results` and the deployments, and deletes at the broker what none of them needs. What it cannot read it leaves alone until the next pass. A sandbox without any trace in this database is never deleted.

## Rules for the operator
- **One attestor app has one database**, and the api and the worker share it. A second attestor under the same app id with a database of its own would see the first one's sandboxes as unknown.
- **One attestor in a broker's `GRANTEE_APPS`.** Used nonces are known to one database only.
- **Keep the two broker settings while placements name that broker.** Taken away or changed, those sandboxes cannot be reached: they are neither started, stopped nor deleted, and stay paid for. Stop or reset the agents first.
- **After restoring an older database** look for the error in the first row of the next table. Those sandboxes were bought after the backup.

## What the log says
| Line | Meaning | What to do |
|---|---|---|
| `this attestor ordered a sandbox its database has never heard of` (error) | an older database was restored, or a second attestor runs under this app id | find out which. When no agent needs the sandbox, its payer deletes it at the broker; the line has the sandbox id and the payer |
| `placements name a sandbox broker other than the configured one` (error, at the worker's start) | the broker's app id was changed | put the old one back, or end those agents |
| `a placement write failed and its sandbox could not be deleted at the broker` | database and broker failed one after the other | nothing: the next pass deletes it. When it stays, look at the database |
| `deleted a sandbox that somebody paid for and no agent used` (warning) | the pass did its work | nothing. Often: creates end without an answer, look at the broker |
| `lost sandboxes could not be looked for or not be deleted` (warning) | the broker or the database did not answer | nothing, it is tried every minute |
| `sandbox broker not authenticated` (warning) | the broker is down, or its app has no node the scan verifies | look at the broker and the scan; the deposit way is not affected |

## Codes a client sees
| Status and code | Meaning |
|---|---|
| 402 or 409 `sandbox_grant_missing` with `"way":"account"` and `"action"` | the payer has not given the permission, or it does not name this action |
| 402 `account_refused` with `"reason"` | the 0G account pays for nothing now: `no_funds`, a budget, a closed account, a key that is not usable |
| 409 `not_the_payer` | somebody else pays for this sandbox. A reset onto the own account runs the agent there |
| 409 `wrong_seller` | the message was signed for the other way |
| 503 `sandbox_broker_unavailable` | the broker cannot be reached or takes no requests from this attestor; nothing was changed |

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
- **一个 0G 账户**，并且钱包是账户的一把钥匙。
- **在 broker 上的一次授权**：签一次名，允许本认证器在某个日期之前替这个钱包创建、启动、停止和删除沙盒（`/sandbox-grant`，`way=account`）。授权随时可以撤回；撤回后正在运行的继续运行，停止和删除始终可用。

签创建请求的钱包是*付款人*。只有付款人能再次启动这个沙盒；凡是有权停止智能体的人，都能停止它的沙盒。

## 数据表
| 表 | 存什么 | 行丢了会怎样 |
|---|---|---|
| `sandbox_placements` | 沙盒在哪里买的、谁付款、公开地址 | 认证器会把它当成押金方式的沙盒 |
| `spent_envelopes` | 已用过的签名消息编号，保留到消息过期（5 分钟） | 同一条消息可能被再用一次 |
| `placed_creates` | 每次下单前先写的一条记录 | 创建没有回音的沙盒就没人找得到 |

## 没人用的沙盒
下单后没收到回音，会留下一个有人付钱、却没有智能体知道的沙盒。worker 会去找：付款人名下有超过 10 分钟的下单记录时，每分钟查一次；启动时和每天再把所有付款人查一遍。它拿 broker 的清单和上面几张表、`runtime_create_results`、部署记录对比，谁都不需要的就在 broker 上删掉。读不到的先不动，下一轮再看。在本数据库里毫无痕迹的沙盒，绝不删除。

## 运维规则
- **一个认证器 app 只用一个数据库**，api 和 worker 共用。用同一个 app id 再起一个带独立数据库的认证器，它会把前一个的沙盒都当成陌生的。
- **一个 broker 的 `GRANTEE_APPS` 里只放一个认证器。** 用过的消息编号只有自己的数据库知道。
- **还有沙盒记在某个 broker 名下时，不要改动或删掉这两个 broker 设置。** 改了之后，那些沙盒既启动不了，也停不掉、删不掉，钱还在扣。先停止或重置这些智能体。
- **恢复了旧备份之后**，留意下表第一行的错误：那些沙盒是在备份之后买的。

## 日志怎么看
| 日志 | 含义 | 怎么办 |
|---|---|---|
| `this attestor ordered a sandbox its database has never heard of`（error） | 恢复过旧数据库，或者有第二个认证器在用同一个 app id | 先查清是哪一种。确认没有智能体需要它之后，由付款人在 broker 上删除；日志里有沙盒 id 和付款人 |
| `placements name a sandbox broker other than the configured one`（error，worker 启动时） | broker 的 app id 被改过 | 改回去，或者先结束那些智能体 |
| `a placement write failed and its sandbox could not be deleted at the broker` | 数据库和 broker 先后出错 | 不用管，下一轮会删掉；一直出现就查数据库 |
| `deleted a sandbox that somebody paid for and no agent used`（warning） | 清理起了作用 | 不用管；经常出现说明创建常常没有回音，去看 broker |
| `lost sandboxes could not be looked for or not be deleted`（warning） | broker 或数据库没回应 | 不用管，每分钟重试 |
| `sandbox broker not authenticated`（warning） | broker 没在运行，或者它的 app 没有通过 scan 验证的节点 | 查 broker 和 scan；押金方式不受影响 |

## 客户端会看到的错误
| 状态码和错误码 | 含义 |
|---|---|
| 402 或 409 `sandbox_grant_missing`，带 `"way":"account"` 和 `"action"` | 付款人没有授权，或者授权里没有这个动作 |
| 402 `account_refused`，带 `"reason"` | 0G 账户现在付不了款：余额不足、预算用完、账户已关闭、钥匙不可用 |
| 409 `not_the_payer` | 这个沙盒是别人付款的；重置到自己的账户后可以运行 |
| 409 `wrong_seller` | 消息是为另一种付款方式签的 |
| 503 `sandbox_broker_unavailable` | broker 连不上，或者不接受本认证器的请求；什么都没有改变 |
