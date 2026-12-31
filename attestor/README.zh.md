# AgenticID Attestor

> AgenticID 协议的链下后端 —— 把 owner、TEE、链上合约这三个不同信任
> 域协调起来。

Attestor 代表 owner 发起 mint tx、给经过 RA 的 Agent TEE 派
`agent_seal_priv`、把每个 agent 的 iData 加密上传到 0G Storage，并把
链上索引实时同步给前端。在 trust chain 里它处于**链 ↔ TEE 之间的
中介**位置，本身也作为一个 Tapp app 注册在 TappRegistry 上（每把
`agent_seal_priv` 怎么由 KMS per-seal 派生、为什么没有常驻 master 见
[`../sealed/TRUST_MODEL.zh.md`](../sealed/TRUST_MODEL.zh.md)）。

三个 binary 共享一份 Postgres、对外暴露 HTTP + WebSocket：

- **api** — owner 入口（deploy / 生命周期）、容器 `/provision` +
  `/status` 接收、`/probe` 同步探活、WebSocket 实时事件推送
- **worker** — 异步任务消费者；跑 mint tx / sandbox 生命周期，并把新 agent
  的第一份数据送进存储（见 `docs/sandbox-lifecycle.md` 的"第一份数据"）；带 60s sweep loop（job retention + job reaper +
  provision deadline + heartbeat staleness），另有一个 loop 到链上查询未结束的
  mint，一个 loop 发送各 agent 的提交（见下），每次启动后还会检查一次 sweep 不看的
  sandbox（见 `docs/sandbox-lifecycle.md`）
- **indexer** — 链上事件监听 + AgentCard 重建；Postgres 落库后通过
  EventBus 推 WS 给前端

目前三个 binary 跑在一个节点上，但设计并不绑定单机：队列用
`FOR UPDATE SKIP LOCKED` 领活（`shared/src/jobs.rs`），任意多个
worker 可以共享；agentSeal 由 KMS per-seal 按需派生，任何节点都能 provision 任何 agent，节点
本地没有密钥状态。多节点**尚未实际跑过**——生产使用共享 KMS 稳定 app signer、
绑定实例的 AgenticID 授权与 gas；Postgres 从
per-host compose 里抽出来共享、以及 **indexer 保持单实例**（链上
checkpoint 是单写者，两个 indexer 会重复消费事件）。归属
node-federation 工作流。

job payload（owner 签名的 iData 明文、带 env 的 sandbox envelope）以明文
JSON 存储。一行只在 job 处于 pending 时持有 payload：claim 时清空，所有
在执行前就把 job 判失败的路径（payload 无法解码、owner envelope 已过期）
也会清空。落盘保护来自 tapp FDE 卷：`docker-compose.yml` 声明了
`x-tapp: data: encrypted`，Postgres 的 named volume 因此落在 app 由 KMS
加密的卷上。放在这个卷之外的 Postgres（例如多节点共享的那种）会以未加密
形式保存 pending payload。

worker 同时执行最多 16 个 job，停止另有八个；同一个 agent 的 job 按先后来。收到停机信号
（SIGTERM）后不再领新 job，手里的做完就退出；`docker-compose.yml` 的
`stop_grace_period` 给它一分钟。日志里的 `job done` 和 `job failed` 带着用时（`took_ms`）。

worker 从不重新排队 job。job 运行期间每 30 s 刷新该行的 heartbeat；sweep
里的 reaper 会把 heartbeat 超过 5 min 的 running job（其 worker 已经不在）
以及 owner envelope 在 30 s 内过期的 pending `/start`、`/stop`、`/reset`
job（claim 也会跳过这些）标记为失败。对被放弃的 deploy、clone、retry 或 reset，
它把还没结束的 storage stage 和还没发出的 mint 置为失败，下一次创建就能把它们补完；
身份失败的行会交出它的沙箱（见 `docs/sandbox-lifecycle.md` 的“身份”）。它给没有
provision deadline 的 `Submitted` 容器补上标准的 5 min deadline；`Submitted` 的
mint 一律不动，由链上结果决定。被 reap 的行会记录原因，直到这些后续
处理跑完为止：后续处理出错、或者执行 sweep 的 worker 先退出了，下一轮 sweep
都会重试，期间 retention sweep 也会保留这一行。只是卡住（而非退出）的
worker 会从下一次 heartbeat 得知自己的 job 已被 reap，随即放弃该 job；
`done`/`failed` 只会替换 `running`，所以它迟到的结果不会覆盖被 reap 的行。

sweep 还会把容器已经 15 min 没有发 `/status` 的 running deployment 与它的 sandbox
对账。provider 给出答复时以它为准：sandbox 已删除则把 agent 标为 failed；其他非运行
状态（包括 `error`）标为 stopped，owner 可以 resume。处于 `error` 的 sandbox 不会因此
被删除：它的磁盘是 agent 尚未保存的内容的唯一副本。
sandbox 处于 started，或 provider 查不到它的状态时，由 agent 的 `/healthz` 决定：
没有应答时，sweep 停掉它的 sandbox，并把 agent 标为 stopped；不删除 sandbox，计费就此
结束、磁盘保留。provider 让 sandbox 一直停在起始状态且没有期望状态时，心跳过期满半小时同样
停掉，行记为 Stopped。这个判断依赖心跳过期，所以只适用于本可以
上报的容器。首次 provision 不是在 0.4 下完成的容器无法上报：attestor 拒绝它的上报。
对这样的容器只看 provider 的答复；不会探测它，也不会因为不可达而删除它。0.4 容器只有在
provider 提供有效的 attestor TLS 声明（sealed 用它 pin 这个 attestor）时才能上报。
因此 worker 每轮 sweep 都向 provider 取这份声明，只有在过去 15 min 的每次检查中
provider 都提供了它，才把过期心跳当作故障；每次 worker 启动后也要先等这 15 min。
provider 故障期间，running 的 agent 因此保持 running，不会被标为 offline。provider
自己的答复不受这个等待影响。

**agent 的提交。** 从 AgenticID 1.5.0 起，把 agent 的改动写上链的 `update` 由 attestor
发送，gas 由它的钱包付。sealed 先在 `POST /agent/commit` 问一声现在收不收，再把提交交到那里。
`agent_commits` 表对每个 agent 同一时间只收一笔，并限制频率：先可以连续十笔，之后每七分钟
多一笔；上了链的提交每用 75 万 gas 算一次，一笔最多用 1200 万；没花交易的提交按 30 秒算。
所有 agent 加起来，24 小时内最多 `ATTESTOR_SAVES_A_DAY` 次（默认 2000，算法相同，没了结的
也算），一个 agent 最多用其中五分之一（至少 20 次）；总数用完后只收正在停止的容器的最后一笔。
停止、重置或更换 operator 刚结束的那次启动，它的容器还可以交最后一笔，期限 60 秒，或者到
下一次启动开始为止。最后一笔可以比频率限制多超前十笔，也可以比这个 agent 的份额多十次。它
不用等同一个容器没了结的那笔：那笔还没发出交易时直接顶掉它，已经发出时排在它后面。同样内容
再交一次，得到的是上一次的结果；其他已经完成的提交，在还轮不到新的一笔时也一样。用同一块磁盘
重新启动的容器，也可以顶掉还没发出交易的那笔。

worker（`crates/worker/src/commits.rs`）同时处理八笔，同一个 agent 的一笔一笔来。它向一个
已经看到这个 agent 上一笔提交、也看到容器读过的那个区块的链节点读条目，和提交所基于的版本
（或者排在它前面那笔的版本）一致才发送；拿到钱包后，再看一次条目和 owner。收下的提交，不管
它的容器后来怎样都会执行。链、数据库或钱包一时办不了，或者 AgenticID 暂停了、暂时不收这个
attestor 的提交，就放回去，5 秒到 2 分钟后再试，位置让给别的提交。只有下面几种情况，提交会
不执行就结束：

- 链上已经变了，或者 agent 换了 owner（连续看三次都是）；
- 合约连续三次拒绝，交易第三次回滚或丢失（每次都计数），或者要用超过 1200 万 gas；
- 试了 30 分钟还没发出交易，而它的容器还在运行（或者又启动了）：由那个容器重新做一笔（钱包
  没上链的调用太多时只是等着）；
- 试了 30 分钟，它要的钱比钱包里的多，而别的提交钱包付得起；
- 收下已经 6 小时、试了 30 分钟，而它的容器已经不在。这时 agent 的状态里会写明最后存的内容
  丢了，或者停着的沙箱里还有；
- 被同一个容器后来的一笔顶掉。

只要它还可能上链，就不会放弃。worker 每次动手前先在 `wallet_transactions` 里找：有没有这笔提交
已经发出、却没记下来的调用（worker 被杀，或者节点没有答复）。有就跟着那一笔。读不到这个 agent
的链上条目时也一直等着，不管多久。

**钱包**（`crates/shared/src/wallet.rs`）。attestor 自己发的每个调用（mint、克隆、agent URI、
提交），从发出之前到上链后 7 天，都记在 `wallet_transactions` 里。下一个 nonce 从这里取，还没
上链的调用不会再发一次。worker 每 30 秒把没上链的交易重新交给链节点，节点忘了它们、或者节点
没有对等节点，都不会丢。最早一笔没上链的交易过了 3 分钟、60 个区块还没动静时，所有没上链的
交易用原来的 nonce 重新签名：比其中最贵的再贵四分之一，小费不低于节点推荐的，最高是它的三倍，
也不超过 `ATTESTOR_MAX_FEE_GWEI` 的三倍。费用上限跟着涨，每次至少一成，因为两样都涨节点才会换掉原来的
交易；实际付的是小费加基础费。从第一笔起，钱包付得起几笔就提几笔。新的调用也用这个
价格，直到最后一笔提过价的交易上链一小时之后。拿最初的交易哈希来查，得到的是真正上链那笔的
收据。

同时最多有 12 笔提交、各种调用合计 16 笔没上链，因为节点之间对同一个发送者只收这么多；再多的
提交等着，不会丢，其他调用最多等 5 分钟，之后按没发出去处理。

排在最前面的那笔，如果节点拒收它满 15 分钟、却收下替它的空交易，就由空交易占掉它的 nonce。两次拒收
之间最多算 2 分钟；节点收下了它，或者只是钱不够，就重新计时。表里没有的调用（更早的镜像发的，或者
数据库恢复到了更早的时刻）也这样让位：空交易每次贵四分之一，直到节点收下，最多加七次。
日志会写明是哪一笔、哪个 agent（`concerns`）：提交会再试（最多三次），mint 会失败、可以重试，
agent 的地址则要把那一行的 `agent_uri` 清空才会重新发送。链回退 N 个区块时，链上已经没有的调用
在 N + 100 个区块之后再发一次。

链要的价格高于上限时，什么也发不出去，日志每隔几分钟会说明：调高 `ATTESTOR_MAX_FEE_GWEI`，再
重启 worker。如果最前面那笔因为别的原因停住（节点留着它，却一直不打包），用 `SELECT nonce,
what, void, tip, priced_at FROM wallet_transactions WHERE settled_at IS NULL ORDER BY nonce`
看没上链的有哪些，再用 `UPDATE wallet_transactions SET void = TRUE WHERE settled_at IS NULL AND
nonce = <最前面那笔>` 放弃它：一分钟内会有一笔贵四分之一的空交易占掉它的 nonce。不要删掉这一行，
这时要用到它的价格。数据库恢复到以前的时刻之后，节点上那笔的价格可能比这一行写的高，怎么顶都会被拒绝：
先把那个价格写进这一行的 `tip` 和 `most`。

有另一块磁盘的提交没了结时，`/provision` 不答复这个 agent 新的启动；重置之后，还会等旧容器的
最后一笔，等到那个容器说明不会再存，或者它结束后 20 秒为止。重新启动的容器不用等自己磁盘上
就有的内容。
被换掉的沙盒等它自己停好才删，最多等 20 秒（从叫它停时算起）。

上一个真正运行过 agent 的容器如果用的是另一块磁盘、属于同一个 owner，而它的内容可能没有全部上链，
`/provision` 会在 `lost` 里写明原因，直到新容器的 agent 运行起来为止；sealed 把它给 owner 看 30 分钟。
容器最后一句话（`over`）按角色写明：它磁盘上的内容存在哪些哈希下。attestor 原样留着，作为 `last_word`
交给新容器；新容器拿它和自己启动时读到的条目比，有角色对不上才显示 `lost`。所以最后有哪些提交没了结、旧容器
知道多少，都不要紧。`lost` 里的原因是最新一笔提交为什么被放弃，或者容器说的为什么没能交（`left`）。没来得及
说话就被杀掉的容器，看它的最后一笔提交；没有最后一笔时，owner 会看到"可能有内容没存上"。attestor 从
`/status` 听到过它在运行、收过它的提交，或者听到过它的最后一句话，就算它运行过。自己提交的 sealed
（0.7.0 之前）不用说明。

每笔提交还写明这个版本在 0G Storage v2 上由哪些文件组成，以及容器传上去、但没有哪个版本用到的
文件（`loose`）。`agent_files` 表记着每个文件从哪一笔提交到哪一笔提交在用，所以任何旧版本的
文件清单、一个账户现在存了多少（没成功的提交传上去的也算），都查得到。

这些清单别处没有：数据库恢复到更早的时刻之后，在那之后提交过的 agent 就没有链上当前版本的
清单。要恢复到最后一刻，不要恢复到昨晚的备份。那之后做的克隆补建回来时没有来源，要先写回去
才能启动：`UPDATE deployments SET clone_params =
'{"source_seal_id":"0x<来源>","name":"","description":""}' WHERE seal_id = '\x<克隆>'`
（三个字段都要有，否则所有 agent 的列表都读不出来）；克隆的克隆，两行都要写。下面说的清理不会删它
要用的文件：indexer 看到 mint 时就记下了它带来的版本（`source_versions`）。

每次保存都往 agent 的存储账户里写新文件，不覆盖旧的，付费的人要为全部文件付钱。worker 每小时
（`crates/worker/src/clean_up.rs`）删掉没人再需要的文件，用的是账户里一把专用的钥匙，它只能删除。
同时满足下面几条的文件才会删：

- agent 最新的一次保存就是链上的版本，并且没有保存在进行；
- 链上的版本和它之前 5 个内容不同的版本都没有用到它；
- 24 小时内没有哪个版本用到它，也没有哪笔提交提到它；
- 没有克隆在用包含它的版本。克隆那一行的 `deployments.source_versions` 记着它用过的来源版本：
  出生时的版本（mint 发出之前就写下），和每次为合并拿到钥匙的那个版本。只要有别的 agent 的行
  写着某个版本，它就留着，不管那一行的来源是谁。

`agent_files` 多了两列：`going` 是什么时候标记要删的，`gone` 是从什么时候起已经删掉。标记在提交
用的同一把锁里打上，然后才去请存储删除。没有答复时标记留着，下一轮再问；存储不为这个账户服务时
（没人付费），这一轮打的标记取消。提交里提到有标记的文件会得到 `409 files_gone`，容器把那份内容重新上传。
算账户存了多少时，已经删掉的不算。

要盯住 attestor 的钱包。它也为新 agent 的第一份数据在存储 v1 上登记：每个文件一笔交易，最多八笔
同时未完成，测试网 1,000 gwei 时每笔 0.59 0G。最早一笔没
了结的提交超过 5 分钟，或者 agent 们已经用掉当天次数的一半时，worker 每分钟打一条 error；
钱包按现在的出价付不起 100 笔提交（一天的总数更少时按总数算）时，每十分钟打一条；交易按最高出价仍
上不了链时，每隔几分钟打一条。一笔提交 20 秒没有结果时，api 会打一条 warning，所以 worker 停了
在这里看得到。
一笔提交用 54.5 万 gas（mainnet 截至 2026-12-25 最近 60 笔的中位数，按由 attestor 发送估算，
其中 13 万是合约检查发送者用的）：2 gwei 时是 0.0011 0G，testnet 1000 gwei 时是 0.55 0G。
有提交的 agent 一天一笔（中位数），最多 20 笔（截至 2026-12-25 的 14 天，107 个 agent 共
233 笔）。打开 `ATTESTOR_PQ_DATA_KEYS_ENABLED` 后，每笔提交都要重写更长的 sealed key，六个条目
多约 110 万 gas，是中位数的三倍，算三次。把 agent 换到这种 key 的那次启动约用 600 万 gas，算
八次，所以打开之前先调高 `ATTESTOR_SAVES_A_DAY`（250 个 agent 光是换 key 就用完 2000 次）。

从没有 `wallet_transactions` 的版本升级时，要等钱包没有未上链的交易（`cast nonce <钱包>` 和
`cast nonce <钱包> --block pending` 相同）。新版本不认识旧镜像发出的调用：其中一笔停住时，所有提交
要等 20 分钟左右，然后那笔被放弃。

退回没有 `first_data` 表的版本之前，先等存储收齐：`SELECT count(*) FROM first_data JOIN
deployments USING (seal_id) WHERE stored_at IS NULL AND agent_id IS NOT NULL` 为 0。旧镜像既不会把这些数据送进存储，也不会提供它们；数据不在存储里的
agent 启动不了。

从加密 job payload 的旧版本升级时，先排空队列：停掉 api 和 indexer 服务，
不再进新 job（indexer 从 checkpoint 继续，不会漏事件），worker 保持运行。
旧版 worker 开始一个 job 时打 `claimed job`，只在失败时再打一行
（`job failed`），所以当超过一个 job 可能运行的时长都没有新的 `claimed job`
行时，队列就排空了：留 15 分钟；如果最后 claim 的是带多个 iData 条目的
deploy，要留得更久（每个条目的上传预算是 750 s）。能连到数据库时，
`SELECT count(*) FROM jobs WHERE status IN ('pending','running')` 返回 0
即可确认。然后再升级。旧版本写入的 job 无法解码：pending 的会在 claim 时
判失败（`undecodable job payload`），running 的会被 reap（`job reaped`，
没有 `seal_id`），两者都不会结算它的 deployment，该 deployment 会一直停在
`deploying`，只能重新部署。从本版本起，worker 在每行 `claimed job` 之后都会
打 `job done` 或 `job failed`（或由 reaper 记为已 reap），以后排空队列只看
worker 日志即可。

### 升级到 AgentDNA 0.4

0.4 同时改变 provider 证书（v3）、attestor TLS 声明和 `/provision` 请求，不兼容旧版本：
每个 agent 都需要新容器。按顺序执行，每一步的检查通过之后再继续。

开始第 1 步之前，要升级的 attestor、sealed 和 provider 镜像必须是用发布分支头构建、并已在
dev 上通过发布测试计划的那几个：记下它们的 digest，并且只升级这些 digest。第 4 步的升级是
单向的，第一次线上 provision 发生在第 5 步，所以没有在 dev 上跑过的改动会在所有 agent 都已
下线之后才第一次遇到线上 provider。

1. **镜像。**构建 sealed 镜像（`sealed/images/harness/Dockerfile`），注册为 provider
   snapshot，并把其镜像哈希列入信任注册表（AgenticID 1.4.0 起在 TrustRegistry 上调
   `list(keccak256("image"), <hash>)`，经拥有该注册表的本环境 Timelock 排期执行，
   mainnet 要等 1 天；更早的 AgenticID 上用 `addValidFrameworkHash`）。
   这个镜像不带 sealed，也不带 harness 包：用它的 Dockerfile 构建这两样（导出命令
   写在 `sealed/images/harness/Dockerfile` 开头），以各自的 sha256 命名附到
   `0gfoundation/0g-agentic-id` 的 `artifacts` 发布（release）上，并在这个镜像的任何容器
   启动之前列入它们的哈希（`keccak256("sealed")`、`keccak256("harness")`）：在那之前它
   什么都不运行。检查：镜像的 `isValidFrameworkHash(<hash>)` 返回 `true`，sealed 和
   harness 哈希的 `isListed` 返回 `true`，且
   `https://github.com/0gfoundation/0g-agentic-id/releases/download/artifacts/<sha256>`
   能取到两个文件。
2. **配置。**在第 4 步升级 attestor 之前，把 `ATTESTOR_SANDBOX_SNAPSHOT` 和
   `ATTESTOR_FRAMEWORKS` 指向新的 snapshot（`ATTESTOR_FRAMEWORKS=0g-harness:<新的 snapshot>`）。
   写着 `dsh`（testnet 上是 `dsh:0g-sealed-dsh`）或已下线框架的条目会让 api、worker 和
   indexer 启动失败。检查：升级后 `GET /config` 列出 `0g-harness` 及其新 snapshot。
3. **暂停并排空。**公告一个窗口，期间 owner 不部署也不 reset：provider 与 attestor
   版本不一致时 create 会失败，无论哪一方先升级。同一公告中说明：第 4 步 provider 升级时
   所有 agent 都会下线，并一直保持下线，直到 owner 在第 7 步之后 reset。按上文排空 job
   队列。
4. **在该窗口内升级 provider 和 attestor。**检查：`GET <provider>/api/attestor-tls`
   返回 200，`GET <ATTESTOR_URL>/attestor-tls?provider=<provider signer>` 返回 200，
   且 api 日志出现 `attestor tls self-check: provider statement verified`。自检只在
   api 启动时运行一次：如果 attestor 先于 provider 提供声明启动，自检记录的是
   `attestor tls self-check: no valid provider statement`。此时上面的转发请求会加载声明，
   并记录 `attestor tls: provider statement refreshed`，同样算检查通过（重启 api 会重新
   自检）。provider 报 `attestor instance requires explicit re-authorization` 说明它保存的
   attestor 实例已过期：先按 sandbox provider 的 `docs/APP_IDENTITY.md` 重新授权该实例
   再继续。
5. **reset 一个。**reset 一个 agent，等到 `running`。用 0.2.2 CLI，
   并用 owner 会用来 reset 的其他每个客户端各做一次：提供内嵌 console 时用 console
   （headless attestor，即 `ATTESTOR_CONSOLE_ENABLED=false`，不提供 console），以及任何
   web 前端。每个客户端各自构造 create 请求，请求必须带上 provider（`provider`，取自
   `GET /config` 的 `sandbox_provider_addr`）和 0g-harness 的镜像（取自 `GET /config`
   的 `frameworks[]`）。缺少 provider 时 worker 会拒绝 create（`owner envelope targets another provider`）。
   sealed 日志
   出现 `attestor tls: statement accepted` 和 `OK   status reported`。被拒的 provision
   会出现在 api 日志里（`provision rejected`），也是该 agent 容器 stage 上的原因。
6. **发布 SDK。**AgentDNA 0.4 的第一个 CLI 是 `@0gfoundation/0g-agentdna` 0.2.2（从 0.4.0 起，版本号跟随发布号）。npm 上已有的版本
   （0.2.0、0.2.1）早于它：它们的 `reset` 可能在 worker 替换容器之前就从 AgenticID 1.3 容器读到
   `running` 并报告完成，部署向导也不会把 0g-harness agent 限定为支持工具调用的模型。
   按[发布顺序](../sdk/typescript/MIGRATION.zh.md#发布顺序)发布 0.2.2 及其兼容包，
   使用 `next` dist-tag。dist-tag 由所有网络共用，而普通安装和 0.6.1 之前的 `0g-agentdna update` 都取
   `latest`，所以 `latest` 保持在仍在 AgenticID 1.3 的网络所用的版本上（mainnet 在其自身的 0.4 升级
   之前即是如此），等所有网络都运行 0.4 后再指向 0.2.2。在正在升级的网络上设置
   `ATTESTOR_CLI_LATEST=0.2.2`，以及一行 `ATTESTOR_CLI_NOTES`，提醒 CLI 用户在 reset 前
   先执行 `npm install -g @0gfoundation/0g-agentdna@0.2.2`（`update` 会装 `latest`），
   并重启 api。检查：`npm view @0gfoundation/0g-agentdna dist-tags.next` 输出 `0.2.2`，
   `dist-tags.latest` 不变，`GET /config` 显示 `"cli_latest":"0.2.2"`。
7. **公告。**使用 CLI 的 owner 先更新（`npm install -g @0gfoundation/0g-agentdna@0.2.2`）。公告里要写明这条安装命令：0.2.2 之前的 CLI 会提示 `update available … 0g-agentdna update`，而 `update` 装的是 `latest`，不是 0.2.2。CLI 需要 Node.js 18 或更高版本，在 Node 16 上会报 `fetch is not defined`。然后 owner reset 自己的
   agent。容器创建于 0.4 之前的 agent 自第 4 步起都已下线，显示为 `stopped`，只有 reset
   才能恢复：0.4 之前创建的 sandbox 不能 resume（`/start` 带 `start`），会得到 409，因为
   那个运行时无法 provision。preflight 要求时，owner 需重新确认 provider（SDK `ack()`）。
   请 owner 错开 reset：签名后约 150 s 内没开始执行的 reset 会被丢弃，agent 保持
   原样，控制台显示 `reset refused: the request ran out before its turn came;
   sign it again`。早于本版的 attestor 显示的是
   `request expired before it ran — sign it again`。0.2.2 的 CLI 会一直等新容器
   直到超时，然后提示 agent 没有上线、请重新 reset。

   第 4 步 provider 升级时会 archive 所有运行中的 sandbox，所以容器创建于 0.4 之前的
   agent 从那时起都已停止。心跳过期 15 min 后，sweep 发现它的 sandbox 已 archive，把它
   标为 `stopped`。它已提交到链上和存储中的状态都保留，reset 即可恢复。仍在运行的 0.4
   之前创建的容器（provider 没有 archive 它）同样无法上报：0.4 attestor 拒绝它的状态上报
   （其 token 格式早于 0.4）。sweep 对它只按 provider 的答复处理（已删除、`error`、
   stopped 或 archived），否则保持 `running`；不会因为不可达而探测或删除它。

**回滚。**0.4 attestor 是单向的：它的 schema 删除了 AgenticID 1.3 attestor 要读的列
（`inference_provider_registry.acceptance_mac`、`deployments.container_pubkey_mac`），
在同一数据库上启动的 AgenticID 1.3 attestor 读不了 provider registry，且 `dsh` 行已改名为
`0g-harness`；它也无法验证 0.4 创建的容器的 v3 证书，也解码不了 0.4 的 job。某一步检查失败时，按该步的处理方法向前修复，不要重新
部署 AgenticID 1.3 镜像。

### 发布通知

每次发布新镜像，都在各环境的发布记录文件（`ATTESTOR_RELEASES_FILE`；`docker-compose.yml` 把 `./releases` 挂到 `/etc/attestor/releases`）里加一条。这个文件由脚本生成，不手写：

- **改了什么、owner 要做什么**：写在 [`CHANGELOG.md`](../CHANGELOG.md) 里该版本的那一节，英文，在设定版本号的那个 PR 里写。第一行是 CLI 显示的一句话摘要。
- **什么时候、替换哪些镜像**：各环境不同，放在该环境的参数文件 [`releases/<env>.json`](../releases)（`testnet`、`mainnet`）里：每个版本的 `published_at` 和 `migrate`。dev 的测试版本用放在 dev 部署目录里的参数文件。镜像哈希和日期都是公开信息（哈希就在信任列表上），所以和说明一样走 PR 审核。
- `node attestor/scripts/release-entry.mjs --changelog CHANGELOG.md --params releases/mainnet.json --min-days 30 --out <机器上的目录>/releases/releases.json` 把两者合成一个文件（测试网用 `--min-days 14`；`node --test attestor/scripts/release-entry.test.mjs` 测这个脚本）。标题还带 `(unreleased)` 的版本、超过 4000 字节的说明、短于最低天数的过渡期（标了 urgent 的除外）都会被拒。带 `--out` 时先在同一目录写临时文件，再改名覆盖：文件的修改时间、大小或 inode 变了，attestor 就重新读取；挂载的是目录而不是单个文件，改名后的文件才看得到。没有 changelog 小节的测试版本，可以在参数文件里自带 `notes`。

生成的文件：

```json
{"releases": [
  {"version": "0.5.0", "published_at": "2026-11-20T00:00:00Z",
   "notes": "Layered runtime (…), owner credentials, …\n\n- Runtime: …",
   "migrate": [
     {"framework": "0g-harness", "image_hash": "0x…", "until": "2026-12-20T00:00:00Z"}
   ]}
]}
```

- `migrate` 列出这个版本替换掉的镜像，每条写明框架和该镜像过渡期的结束时间 `until`。在那之前，旧镜像上的 agent 照常运行；owner 会被提醒把它们 reset 到新镜像（人格、技能、设置和记忆保留，对话重新开始）。
- `published_at` 不早于新镜像成为默认的时刻（`ATTESTOR_FRAMEWORKS` / `ATTESTOR_SANDBOX_SNAPSHOT`，attestor 启动时读取）：owner 看到通知去 reset，必须落到新镜像上。`published_at` 在未来的条目到时间才公开，所以可以提前写好。
- `version` 由 1-64 个 `A-Z a-z 0-9 . _ + -` 组成，已发布的版本不能改名：邮件按 owner、版本和类型各发一次，改名会重发。
- 过渡期主网至少 30 天，测试网至少 14 天，由部署方据此设定 `until`（attestor 不检查）。旧镜像不早于 `until` 下架。`urgent: true` 表示该镜像有安全问题，可能提前下架；提前下架时另发通知。同一个镜像被多个版本列出时，先看 urgent 的条目，再看最早的 `until`。
- 解析不了或被删掉的文件会记日志，继续用上一份有效内容；要撤回全部通知，写入 `{"releases": []}`。
- owner 在三个地方看到：CLI（每周一次，最后 7 天每天一次，列出要 reset 的 agent）、`GET /deployments` 的 owner 视图（`migrate`）、attestor 能发邮件时的邮件（发布时一封，每个过渡期最后 7 天一封）。邮件只发给 agent 链上的当前 owner；发送失败的，下一次每小时检查时重发。
- 发布通知出现之前的旧版 CLI 看不到上面这些，只会显示升级提示（`ATTESTOR_CLI_LATEST`、`ATTESTOR_CLI_NOTES`，每天一次）。所以同一次发版要把两者都设好，`ATTESTOR_CLI_NOTES` 那一句写明过渡期的结束日期和要 reset，例如：`AgentDNA 0.5.0: run 0g-agentdna update; agents on 0.4 images keep running until 2026-12-20, reset them before then`。邮件不受 CLI 版本影响。
- npm 上有了 `ATTESTOR_CLI_LATEST` 写的那个确切版本后，`0g-agentdna update` 就安装它，不论它的 dist-tag；npm `latest` 更新时装 `latest`。`ATTESTOR_CLI_LATEST` 是合法版本号且比 CLI 新时，attestor 重启后升级提示就会显示它；`update` 要等 npm 上有了才装。0.6.1 之前的 CLI 装的是 npm 的 `latest`：`latest` 还指向上一个版本时（[RELEASING.zh.md](../RELEASING.zh.md) §4 里的 `next` dist-tag），`ATTESTOR_CLI_NOTES` 那一句要让 owner 执行 `npm install -g @0gfoundation/0g-agentdna@<版本号>`，写确切版本（`next` 是所有网络共用的，可能已经超过这个网络的版本）。
- sealed 程序和官方 harness 包不用写条目：旧版本下架后，agent 会自己切到已上架的最新版本。
- 镜像下架后，还在用它的 agent 继续运行，直到容器下次启动；那次启动的 provision 被拒，原因是 `recorded image_hash not in validFrameworkHashes: the image was retired; reset required`，owner 会看到这个失败原因。

## Workspace

```
attestor/
├── Cargo.toml                Rust workspace
├── crates/
│   ├── shared/               types / traits / chain / sandbox / crypto / repo / mocks
│   ├── api/                  HTTP + WS server + 静态 web/ 资源
│   ├── worker/               异步任务 + 60s sweep loop
│   └── indexer/              链上事件监听
├── scripts/                  e2e / verify-agent / regression 测试脚本
├── version-meld/             vendored crate 修复，经 [patch.crates-io]（Cargo.toml）接入，Dockerfile 会拷进构建
├── docker-compose.yml        api / worker / indexer / postgres 全栈（`x-tapp: data: encrypted`；Postgres 不对外发布）
├── docker-compose.dev.yml    本地 overlay：把 Postgres 发布到 127.0.0.1:5432，供裸跑的 binary 使用
├── Dockerfile                三 binary 共用镜像（cargo build --release 多入口）
└── .env.example              所有运行时配置
```

## 本地开发

容器化（推荐，跟生产对齐）：

```bash
docker compose build                                # 重 build 三个 binary
docker compose up -d                                # 起 postgres + 3 个 attestor binary
docker compose logs -f attestor-api                 # 看 api 日志
```

Postgres 只在 compose 网络内可达，不会发布到宿主机。

本地构建注意：compose 里设了 `pull_policy: always`，且 `image:` 默认值
（`ATTESTOR_IMAGE`）指向一个 VPC 内网 Aliyun registry tag——出了那个
VPC 默认 registry 根本不可达；而在可达的环境里，`up -d` 会重新拉取
registry 镜像、覆盖你刚 `docker compose build` 出来的本地产物。要真正
跑本地构建，先把 `ATTESTOR_IMAGE` 设成本地构建的 tag（registry 上不存
在的名字），或改掉 `pull_policy` 再 `up -d`。

非容器（裸跑，开发调试用）：

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres   # 只起 Postgres，监听 127.0.0.1:5432
cp .env.example .env && vim .env                    # 填真实 chain / app_id / addr
cargo run -p attestor-api    # 一个终端
cargo run -p attestor-worker # 另一个终端
cargo run -p attestor-indexer# 第三个终端
```

## HTTP 接口

按类别分：

### 静态 / UI

| 路径 | 干什么 |
|---|---|
| `GET /` | 内嵌的 deploy 控制台 SPA |
| `GET /static/ethers.js` | 内嵌的 ethers.js 资源（前端用，不走 CDN）|
| `GET /avatar/default.svg` | 默认 agent 头像（确定性 pixel-art，部署预览用）|
| `GET /avatar/:seed.svg` | 按 32-byte hex seed 派生头像（agent card 等场景）|

`ATTESTOR_CONSOLE_ENABLED=false`（headless 模式）时，`GET /` 和
`/static/*` 返回 404——只有 avatar 路由和下面的 HTTP API 保持可用。

### 健康 / 配置

| 路径 | 干什么 | 鉴权 |
|---|---|---|
| `GET /health` | 进程级 liveness probe | — |
| `GET /config` | 链 RPC / 合约地址 / appId / snapshot 等前端要的公开配置 | — |
| `GET /releases` | 已发布的发布通知，最新的在前：`version`、`published_at`、`notes`（及 `notes_zh`），以及 `migrate`，即每个版本替换掉的镜像和它们过渡期的结束时间（`until`、`urgent`）。见[发布通知](#发布通知) | — |
| `GET /inference/providers` | 带版本的 provider 注册表；可用 `?version=N` 读取经接受凭据校验的历史版本，供 stop/start 保持旧路由；内置初始名单为版本 0 | 公开 |
| `PUT /admin/inference/providers` | 通过 HTTP 发布完整名单，Postgres 留存历史并校验版本，无需 SSH 或重启，见 [运维流程](../sdk/typescript/PROVIDERS.zh.md) | attestor Tapp 当前 owner 签名（EOA/EIP-1271） |

### 生命周期

NFT owner 可以给已铸造的 agent 指定一名运行时 operator（一份签名的 `AgenticID.Operator.v1` 授权）。operator 创建、付费并控制自己的 sandbox，可以启动、停止，凭 `allow_recreate` 还可重建；其余路由不接受该授权。`PUT /operator` 和合约调用只限 owner。日常控制走委托记录（`AgenticID.Delegation` v1，见[委托文档](../docs/delegations.zh.md)）：`session` 记录是属主的浏览器，`operator` 记录是平台替属主在所列 agent 上行事。参见 [运行委托 API](./OPERATORS.zh.md) 和 [SDK 使用流程](../sdk/typescript/OPERATORS.zh.md)。

| 路径 | 干什么 | 鉴权 |
|---|---|---|
| `POST /deploy` | 用户部署 agent。`i_data` 不需要 `framework` 条目：部署行记下 `ATTESTOR_FRAMEWORKS` 的第一项（`deploy_framework`，`crates/shared/src/i_data_validate.rs`）；LEGACY(framework-migration)：带了这个条目时，它只能出现一次，并且要写本 attestor 提供的框架（否则 `400`）。sandbox envelope 的 `env` 含 `API_KEY` / `SEAL_SECRET_ENV` 以外的键时返回 `400` 并指出该键。带 `await_credentials: true`（与其余字段一起签名）时，容器第一次 `/provision` 会等 agent 的凭据集存好，最多等到 worker 接手部署后 60 秒：SDK 在部署被接受后立即把模型 key 存进凭据集。带 `await_storage_card: true`（同样签名；在 `GET /config` 写着 `storage.deploy_awaits_card` 的 attestor 上才起作用）时，会等 agent 的存储卡生效，最多 20 秒，这样它第一次运行的数据就在 0G Storage 上。容器在 mint 发出后立即创建 | owner EIP-191 + sandbox envelope EIP-191 |
| `POST /clone` | 源 owner 为另一 owner 铸一个全新 agent，复用源的链上 iData（dataKey 重封给新 agentSeal）；落 Offline，由新 owner 自行上线。经 CloneGate `cloneFrom` 铸造，`caller` = 验过的 owner，克隆体的来源记在链上（CloneGate 1.2.0+；gate 较旧或未配置时走 `registerWithSeal`）。contract 模式（买家，由源的 clone policy 判断）也经 `cloneFrom` 铸造 | owner EIP-191，校验签名者 == **链上实时 `ownerOf(source)`**（非自声明 owner）；contract 模式：买家的意图 + 实时 policy |
| `POST /start` / `/stop` / `/retry` / `/reset` | 启停 / 重试 / 重置。只有当前启动票据为其签发的 sandbox 才能 `start`（resume），否则返回 `409`：AgentDNA 0.4 之前创建的 sandbox（没有启动票据，或票据没有签发时间），以及 reset 的 create 失败后仍留在记录上的旧 sandbox，都无法 provision，需 reset。对部署失败的 agent，任何 create（`reset`、`retry`、首次 `start`）都会先把部署补完：需要时重新存数据、重新铸造。envelope 的 `resource_id` 不是该部署当前 sandbox 的 `start` 或 `stop` 同样返回 `409`（API 与 worker 都会检查），因此 reset 之前留存的 sandbox id 不会以该 agent 的名义被启动或停止。create envelope（reset、首次 provision 的 `start`、`retry`）的 `env` 含 `API_KEY` / `SEAL_SECRET_ENV` 以外的键时返回 `400` 并指出该键，不会排入任何任务 | owner 或 operator 的 envelope：`start` resume 需 `start`，`stop` 需 `stop`，`reset` 以及替换现有 sandbox 的 create 需 `recreate`，创建首个 sandbox 需 `start` 或 `recreate`。`/retry` 接受当前 owner 签名的 create envelope；没有时返回 `401`，不看请求体里的 `owner` 字段。委托记录的持有者为 `POST /start`（resume）与 `POST /stop` 签 envelope 并附带记录头：两者都以 attestor 的 app 身份运行，都需要属主的沙箱授权（没有则 `409 sandbox_grant_missing`——启动需 `start` 动作，停止需 `stop` 动作）；create、reset 与重试从不接受记录。每个钱包控制自己的 sandbox |
| `GET /operator` / `PUT /operator` | 读取公开授权摘要（`seal_id`、实时 owner、`operator`、`version`、`expires_at`、`allow_recreate`、`checkpoint`）；owner 通过带版本的签名、基于链上 checkpoint 指定、更新或撤销 operator（`AgenticID.Operator.v1`：`allow_recreate` 即重建权限）。指令无效返回 `400`。每次授权更新都会撤销当前 boot，并排队清理旧 sandbox | GET 公开；PUT 校验实时 NFT owner 的 EIP-191 签名，见 [委托 API](./OPERATORS.zh.md) |
| `GET /settings?seal_id=0x…` | owner 读自己的配置文档，连带当前 `version`（下一次写要签的 base）。文档是 owner 的，不进任何公开层——只有这一条路能读。响应还带 `confirmed_version` / `attempts` / `fallback_active`：客户端据此告诉 owner「上次推送没起来、agent 正跑着上一份文档、再推一次就是重试」| owner 对 `AgenticID.Settings.v1:0x<sealId>:<ts>:<base version>` 的 EIP-191 签名（放 `X-Auth-Message`），校验到**链上实时 owner**；或含 `settings` 的 `session`/`operator` 委托记录的持有者对同一消息的签名（附带 `X-Delegation-Record`/`-Signature` 记录头） |
| `POST /settings` | owner 写 agent 的那一份配置文档。attestor 只当**不透明 blob** 存：不解析、不校验、不打日志，所以扩配置词表永远不用改 attestor。不上链——配置可随时重给，记忆不行。写是 compare-and-swap：base version 过期就 409 带 `current_version`，于是抓包重放回不去旧文档，两个客户端也不会互相无声覆盖 | owner 对 `AgenticID.Settings.v1:0x<sealId>:<ts>:<base version>:<文档 sha256>` 的 EIP-191 签名（放 `X-Auth-Message`），校验到**链上实时 owner**；或含 `settings` 的 `session`/`operator` 委托记录的持有者对同一消息的签名（附带记录头） |
| `GET /credentials?seal_id=0x…` | owner 读 agent 的凭据集（定义；值只以加密给 agent 的密文出现）、写回，以及下一个凭据集要签的所有权纪元。每个 agent 一份，属主的；含 `credentials` 的 `session` 记录读到同一份。见 `sealed/CREDENTIALS.zh.md` | owner 对 `AgenticID.Credentials.v1:0x<sealId>:<ts>:0` 的 EIP-191 签名，校验到**链上实时 owner**；mint 之前校验到部署记录里的 owner；或含 `credentials` 的 `session` 记录持有者对同一消息的签名（附带记录头） |
| `POST /credentials` | 存入新的凭据集。EIP-712 `CredentialSet` 必须由 agent 的属主签署——其他钱包签的凭据集一律 `403 owner_signature_required`，即使请求带着有效的记录。按版本号比较并交换（409 带 `version`、`owner_epoch`）；新凭据集里仍带 `writeback: true` 的条目，其写回一并保留 | owner 对 `AgenticID.Credentials.v1:0x<sealId>:<ts>:<base version>:<请求体 sha256>` 的 EIP-191 签名，校验到**链上实时 owner**；mint 之前校验到部署记录里的 owner；或含 `credentials` 的 `session` 记录持有者对同一消息的签名 |
| `GET /credentials/pending` | 签名者名下每个 agent 的凭据待办数量（逐个校验链上实时 owner）；含 `credentials` 的 `session` 记录读到同样的数量 | owner 对 `AgenticID.CredentialsPending.v1:<owner>:<ts>` 的 EIP-191 签名；`session` 记录的持有者签同一消息并附带记录头 |
| `GET` / `POST /credentials/notify` | owner 读取或设置（`{"email": … \| null}`）自己的通知地址，何时发信见 [owner 通知](#owner-通知)；响应说明这个 attestor 是否发邮件 | owner 对 `AgenticID.CredentialsNotify.v1:<owner>:<ts>[:<请求体 sha256>]` 的 EIP-191 签名；GET 接受含 `status` 的 `session` 记录（附带记录头）；POST 只由 owner 亲签 |
| `GET` / `POST` / `DELETE /sandbox-grant` | 属主的 sandbox provider 授权，转发给 provider。`GET ?owner=` 为公开查询（grantee 与当前授权）。`POST` 收 `{"sandbox_envelope": …, "body": "…"}`，`DELETE` 收 `{"sandbox_envelope": …}`；两个 envelope 都按请求绑定——`action` 为 `POST:/api/grants` / `DELETE:/api/grants/<grantee>`，`body_sha256` 为被转发请求体的哈希（delete 为零字节），`provider` 指明目的地——旧式动词 action 答复 400 `request_binding_required`。attestor 以自身 app 身份签名的每个 sandbox 调用（记录授权的启停、管理删除及其他 `HttpSandbox` 调用）同样按请求绑定：`METHOD:path[?query]` 加请求体哈希 | 属主的 EIP-191 签名 envelope |

| `POST /probe` | 同步探活：失联容器 flip 到 `Failed`；sandbox 仍保留但没在跑的 flip 到 `Stopped`（可 Resume）| 无 |

### 容器对接（agent runtime → attestor）

| 路径 | 干什么 | 鉴权 |
|---|---|---|
| `GET /provision?seal_id=…` | 返回 `{"generation", "certificate_required", "layered"}`：已启用的启动代次（不返回票据），当前是否尚未记录容器公钥、下一次启动必须携带证书，以及本 attestor 是否运行分层流程（`sealed/LAYERS.zh.md` 第 10 节）——始终为 true。没有已启用的授权时返回 `403 no authorized boot; reset required` | 公开元数据 |
| `GET /attestor-tls?provider=0x…` | 原样（逐字节）转发 sandbox provider 对本 attestor TLS SPKI pin 的最新签名声明（EIP-712 `AttestorTLS`，取自已发现 provider 的 `/api/attestor-tls`）。转发前检查 provider 签名、租期（最长 300 秒）以及本 attestor 自己的 TLS 公钥在 pin 中；到期前 60 秒刷新，声明到期前 15 秒停止下发（sealed 要求剩余超过 5 秒），且只在刷新时询问 sandbox discovery，因此 discovery 续期或不可用不会阻塞或拒绝缓存能回答的请求。未知 provider → 404；没有有效声明 → 503 并带 `Retry-After: 5`。始终 `Cache-Control: no-store`。每份新声明都会打日志；api 启动时取一次并记录结果。sealed 之后对 attestor 的所有连接都钉在这些 pin 上 | 公开 |
| `POST /provision` | 容器领取 ECIES 加密的 `agentSeal_priv`、owner 配置文档、属主的凭据集（`encrypted_credentials`：`{document, owner_epoch}`，写回已合并，只发给当前所有权）、不透明的单次启动状态令牌（`encrypted_status_binding`，明文 `{"token":"<64 hex>"}`；只存其 SHA-256，旁边记录实际下发的配置版本和摘要），以及不加密的 `owner_since`（当前属主获得该 agent 的 unix 时间，从未易主时为 0）。由 attestor 发送提交时带 `"commits":"attestor"`；只有这时，对有自己存储账户的 agent 才带 `encrypted_storage`（0G Storage v2 的钥匙，加密给这个容器，见 `sealed/ARCHITECTURE.zh.md` §5；对新容器还带 `files`：agent 最新版本由哪些文件组成，每个文件的账户、哈希和大小，最多 512 个、16 MB，好让它一次全读；attestor 已经在读这些文件时带 `files_ahead: true`，用 `POST /agent/files` 取）；`commit_block` 是它为这个 agent 发送的上一笔提交所在的区块，落后于它的链节点看到的是旧版本；`lost` 写明上一个容器为什么可能没存全；带着 `last_word`（那个容器最后说的话）时，只有链上的条目不在它写的那些里才算数。这个 agent 还有提交没了结，或者重置之后旧容器的最后一笔还可能来时，请求在给这次启动计数之前最多等 10 秒，然后答 `503 commit_running`；sealed 会重试，这一行的 `container_status` 会写明原因；所以启动时从链上读到的就是最终内容。上一个容器自己存档时（AgentDNA 0.7 之前的 sealed），从那次启动结束起等 15 秒，因为没有谁知道它的最后一次存档何时完成；那次启动是在 5 分钟之内结束的，`commit_block` 就是等完之后的最新区块。`503 credentials_awaited`：在等 owner 的模型 key（`POST /deploy` 的 `await_credentials`），每次请求最多等 20 秒。`owner` 是这次启动核对过的现任属主：看到另一个属主的链节点是落后的。`first_data` 列出 `GET /first-data/:root` 为这个 agent（克隆则还有它的来源）提供的文件。数据已在 0G Storage v2 上的 agent，遇到不能由 attestor 提交的环境，得到 `503 commits_off`：没有谁能替它保存。**首次启动**携带 v3 证书（`certificate`：`SANDBOX_SEAL_ATTESTATION` 对象，provider 密钥签的 EIP-712 `ImageAttestation`）。attestor 要求签名者与 scope 是已发现的 provider 实例，签发时间在启动票据之前 300 秒到当前时间 + 300 秒之间，镜像在 `validFrameworkHashes` 中，且公钥是 provider 为本 attestor 在当前票据下创建的 sandbox 所报告的公钥（`401 certificate is not for the sandbox this attestor created; reset required`），然后记录容器公钥、镜像和 provider 实例。**之后的启动**不带证书：由已记录的公钥签 boot claim，已记录的 provider 实例必须仍是当前发现的实例（否则 `403 provider instance no longer trusted; reset required`），已记录镜像仍须在白名单中（否则 `401 recorded image_hash not in validFrameworkHashes: the image was retired; reset required`）。没有记录也没有证书 → `409 certificate_required`；证书对应另一把公钥 → `403 container key differs from record; reset required`。每个请求都带 owner 授权的票据、启动代次和容器公钥签名的 boot claim，`boot_started_at` 必须严格递增；create 尚未落库时返回 409。拒绝的请求不删除容器；对已授权启动的 401/403 会打日志（`provision rejected`），在该代次仍有效时作为拒绝原因记在该行；容器保持 `submitted`，到 provision deadline 时以这个原因结束。下一次被接受的启动或新容器的票据会清除它。未确认配置多次启动后回退至 last-known-good（同一次启动的重试，以及同一代次内首次切换到 owner 指定的 sealed，都算同一次尝试）。**分层流程**：由加载器启动 sealed 的容器加上 `sealed_hash`（`0x` + 64 位十六进制），并把它签进 boot claim（`ProvisionBoot.v2:…:<sealed hash>`）；信任注册表的 sealed 名单必须包含它。不在名单上返回 `403`，记为 `last_provision_error`，但不让 agent 下线：sealed 切到最新的已列出版本，在同一代次下重新申领。链上没有信任注册表时带 `sealed_hash` 返回 `503`。不带它的 claim（`ProvisionBoot.v1`）来自没有加载器的镜像，按原流程处理（`crates/shared/src/legacy.rs`）| provider 签名的证书（首次启动）或已记录的容器公钥 + owner 授权的票据、启动代次和容器公钥签名的 boot claim |
| `GET /first-data/:root` | agent 第一份数据里一个文件的密文，与送进 0G Storage 的内容相同（见 `docs/sandbox-lifecycle.md` 的"第一份数据"），存储能提供它之后再保留一天，然后是 `404`。容器用链上的哈希核对，对不上就去存储读 | 公开：存储对所有人提供的就是它 |
| `POST /agent/files` | attestor 赶在新容器之前从 0G Storage v2 读的、agent 最新版本的文件（从 `/reset` 被接受、或者会新建容器的 `/start` 被接受时开始读）：`{"seal_id", "status_binding", "agent_seal_signature"}`。`200` 是一个流，哪个文件先读好就先给哪个：每个文件先是一行 JSON `{"account","chunk_size","hash","size"}`，再是它的 `size` 个字节，与存储里的内容相同，加密给这个 agent。没读到的文件不在里面。容器用哈希逐个核对，其余的自己去存储读。所有 agent 合计最多提前读 128 MiB，每个 agent 同时最多 32 个文件，保留 3 分钟。`404` 没有提前读，`400` 格式不对，`401` 签名不对，`403` 当前是另一次启动 | agentSeal 对 `AgentFiles.v1:0x<seal>:<状态令牌的 sha256>` 的裸 keccak 签名 + 那次启动的状态令牌 |
| `POST /status` | sealed 心跳与状态（`StatusReport.v2` canonical；`StatusReport.v3` 末尾追加等待 owner 处理的凭据待办数量，按 seal 记录：配置了通知时，数量上升会给 owner 发邮件）。签名覆盖状态令牌哈希和实际使用的配置摘要；在一个事务里检查令牌属于当前启动，再更新状态、心跳与精确版本确认。只有实际使用的配置摘要等于该次启动下发摘要的 `running` / `warning` 上报才能提升配置；旧容器上报被忽略，`error` 不改配置。上报的级别和原因（`error_detail`）作为 `container_status` 记在该行 | agentSeal 原始 keccak 签名 + 当前状态令牌 |
| `POST /agent/commit` | sealed 先问现在收不收，再交来一次提交：`{"payload", "status_binding", "agent_seal_signature"}`，payload 是 JSON 文本。问句 `{"v":1,"seal_id","agent_id","ask":true,"last"}` 不改变任何东西（带上 `"over":{"stored":{"<角色>":["<哈希>",…]}}`（一个对象，最多 8000 字节）时，表示这个容器不会再存，别人不用等它，并写明它磁盘上的内容存在哪些哈希下，不需要条目的角色写 `""`；`"left"` 写明为什么没能交，最多 300 个字），答 `200 {next_in, block, held_bytes, max_bytes, open}`：还要等几秒才收（0：现在就收）、上一笔完成的提交在哪个区块、存储账户存了多少和卡能付多少（有账户才带）；还有一笔没了结、这一笔会顶掉它或排在它后面时，带 `open: true`。提交 `{"v":1,"seal_id","agent_id","base","block","entries":[{"description","hash"}],"sealed_keys","files":[{"account","hash","size"}],"loose":[…],"last"}`：`base` 是它所基于的版本，链上所有条目的 dataHash 按顺序拼起来的 keccak256；`block` 是链上已经有这个版本的一个区块，比它旧的节点不算数。`files` 列出这些条目在 0G Storage v2 上由哪些文件组成，`loose` 列出容器传上去、但没有哪个版本用到的文件，都在 agent 自己的账户里。`again`（`[{"hash","mark"}]`）列出其中 attestor 说过已删掉（`gone`）、而容器之后又看到或重新上传了的，每个都带上当时给的编号。`last` 表示容器收到停止信号时的最后一次提交：可以比频率限制多超前十笔、比 agent 当天的份额多十次，不受总数限制，每次启动一次，这个容器另有一笔没了结时也收，attestor 结束那次启动后 60 秒内仍然收。最多等交易 20 秒，最后一次提交不等：`200 {commit, tx_hash, block}`（`tx_hash` 为 null：链上不用变），`202 {commit}` 已收下、还在进行；提交是新的并且列了文件时，带 `held_bytes` 和 `max_bytes`。同一份 payload 在没了结时再交，得到第一次的答复；了结之后，最后一次提交再交得到它的结果（200 或 409），其他的就是一笔新的，链上已经是它时不花交易；还轮不到新的一笔时，已经完成的提交再交还是答 200。`503 chain_behind`：链还不可能走到 `block`（从这个 attestor 的节点最新的区块算起，每秒最多 10 个区块，再加 300 个）。`409 stale_commit`（链上已不是 `base`）、`commit_running`（另一笔没了结）、`commit_failed`、`files_gone`（提到了已经删掉或就要删掉的文件：顶层的 `gone` 是 `[{"hash","mark"}]`，已经删掉；`going` 是 `["<哈希>"]`，就要删掉；容器重新准备这次提交）、`commits_off`（合约不允许这个 attestor）；`429 commit_pace`，带 `Retry-After`；`413 storage_full`（超过存储卡能付的；已收下的提交不会得到它）、`commit_too_large`（账户记录在案的文件超过 10 万个时也是它；从一半起 worker 每小时打一条 error），请求体超过 8 MiB 时是 `malformed_commit`；`400 malformed_commit`、`files_missing`；`403 not_the_current_boot`，前任 owner 的容器也是它 | agentSeal 对 `AgentCommit.v1:0x<seal>:<状态令牌的 sha256>:<payload 的 sha256>` 的裸 keccak 签名 + 那次启动的状态令牌 |
| `POST /merge/keys` | 克隆体的 sealed 在合并上游之前调用（[`docs/clone-merge.zh.md`](../docs/clone-merge.zh.md)）：CloneGate `mergeAllowed(clone)` 同意时，返回来源当前跟踪的那几项（`APPEND_SYSTEM.md`、`skills/`、`memory/`、`memory-public/`）的 iData 条目，每把数据钥匙都重新封给克隆体的 agentSeal（这样合并能打开来源在克隆之后新加的项）。带 `block` 时返回那个区块的条目和钥匙，前提是克隆体那时就能合并（`LEGACY(ecies-data-key)`：来源换过 datakey 之后，用来打开上次合并的版本）。来源的 policy 不同意，或者请求不是来自克隆体当前的运行环境（与 `/status` 相同的检查：没有记录沙盒、启动授权属于前任主人、operator 启动已撤销），返回 `403`；没有记录来源的 agent 返回 `400` | agentSeal 原始 keccak 签名，签 `MergeKeys.v1:0x<seal>:<unix 秒>`，与 attestor 时钟相差不超过 300 秒 |
| `POST /credentials/writeback` | 容器把自己获得的值（轮换得到的 refresh token、MCP 登录结果、浏览器对网页登录所列网站的登录状态）加密给自己的 agentSeal 后存下，供下次启动使用。请求体 `{seal_id, name, writeback}`。只接受当前启动的容器、属主凭据集中带 `writeback: true` 的条目 | agentSeal 对 `CredentialWriteback.v2:0x<sealId>:<name>:<binding>:<boot_id>:<密文 keccak256>` 的原始 keccak 签名，`binding` 为 `value:0x<64 位 hex>`、`mcp:0x<64 位 hex>` 或 `browser:0x<64 位 hex>`（见 `sealed/CREDENTIALS.zh.md`） |
| `POST /settings/seed` | 容器把从旧 config role 里捞回来的配置文档交还 attestor，保证重建容器后不丢。仅播种且一次性：只在 `settings_version = 0` 时落库；行上没有 sandbox 记录时直接忽略（幽灵容器——这个 agent 历史上每个容器都握着 agentSeal 私钥）| agentSeal 对 `SettingsSeed:0x<sealId>:<sha256>` 的签名 |

### 读 / 实时

| 路径 | 干什么 |
|---|---|
| `GET /deployments` | 列出当前 deployment。带 `?owner=` 和 owner 签名时，自己的行还带各 stage、`sandbox_id`、`last_provision_error` 及其时间（`last_provision_error_at`）、`container_status`；已发布的版本替换了该 agent 的镜像时，还带 `migrate`（`version`、`framework`、`until`、`urgent`、`state`：`recommended`，7 天内为 `soon`，过期为 `overdue`）。。记录头（`X-Delegation-Record`/`-Signature`）让记录持有者读属主的行，以记录的 `agents` 与 `status` 权限为限（`operator` 类记录同样适用） |
| `GET /deployment/:seal_id` | 单条 deployment 详情（无需认证；不返回 settings 文档、容器记录、iData 重试材料）。`container_status`（`{level, reason, at}`）是当前容器最近一次 `/status` 上报：`phase` 把 `warning` 显示为 `running`，所以 agent 在运行却无法应答（例如配置里没有模型）时要看这里。新的启动被授权或被接受时清空，该次启动上报之前不出现。`stamp` 随答复内容变化：带上 `?wait=<秒数，最多 20>&seen=<stamp>` 时，答复的 stamp 一变就立刻回答，一直没变就等到时间用完再回答。同时最多有 512 个这样的请求在等，再多的立刻回答 |
| `GET /agent-seal-pubkey?seal_id=` | agent 的 agentSeal 公钥。SDK（以及本 console 的 Restore/Reset）用它加密推理 key（`SEAL_SECRET_ENV`），owner 钱包签名弹窗里不再出现明文 key（issue #166）。只回答已知 seal_id；按 seal 缓存，并限制同时进行的 KMS 派生数量 |
| `GET /ws/subscribe` | WebSocket 事件流（indexer / worker 通过 EventBus 推 ） |

详细签名 canonical 见 `crates/shared/src/auth/`；v3 容器证书和 attestor TLS 声明见
`crates/shared/src/image_attestation.rs` 与 `attestor_tls.rs`，与 provider、sealed
共用的 known-answer 向量在 `crates/shared/testdata/`。

## 链上依赖

| 合约 | 用途 |
|---|---|
| **AgenticID** | NFT mint、iData 注册、镜像白名单 `isValidFrameworkHash`（1.4.0 起经信任注册表读取）以及 `trustRegistry()`。1.5.0 起还有 `update`：`VERSION()` 允许、而且自己受信时，attestor 发送各 agent 的提交，最多每分钟读一次 |
| **TrustRegistry** | 部署方的信任决定（AgenticID 1.4.0 起，经其 `trustRegistry()` 找到）：受信 attestor，以及按类别的代码名单——`image`、`sealed`、`harness`。owner 是本环境的 Timelock（列入和信任是排期执行、可取消的操作；mainnet 延迟 1 天，dev/test 为 0）；guardian 密钥可以立即下架、撤销信任。`/provision` 用 sealed 名单检查分层启动的 sealed 程序。attestor 只读它 |
| **VerifiedFeedbackRegistry** | 验证 ServeProof——agentSeal 的 EIP-191 version 0x00 签名 `keccak256(0x19 ‖ 0x00 ‖ validator ‖ proofHash)`，validator = 本 proxy——并在官方 ERC-8004 reputation registry 之上记录 TEE 标记。attestor 从不写它：只在 `GET /config` 公布地址，并作为 `VERIFIED_FEEDBACK_ADDR` 注入每个新容器（`ATTESTOR_VERIFIED_FEEDBACK_ADDR`）；唯一的读取在 worker / api 启动时——`getIdentityRegistry()` 必须等于 `ATTESTOR_AGENTIC_ID_ADDR`，否则启动失败 |
| **TappRegistry** | attestor / 0g-kms / 0g-sandbox-provider 三个 Tapp app 的代码身份 + 节点签名注册表，也是 provider 证书与 TLS 声明的 EIP-712 `verifyingContract`；`/provision` 用已认证的 sandbox discovery 校验证书签名者与注册 scope |
| **SandboxServing** | sandbox 预付费余额 + voucher 结算；前端 deploy gate 要求 owner 余额 ≥ 0.1 OG |

合约部署 / 升级 / verify 见 [`../contracts/README.md`](../contracts/README.md) §10。

## 关键配置

完整列表在 `.env.example`（约 40 项有效配置，另有若干注释掉的可选项），下面按类别列出 load-bearing 的。

### Chain 接入

| env | 含义 |
|---|---|
| `ATTESTOR_CHAIN_RPC` / `ATTESTOR_CHAIN_ID` | 0G 链 RPC + chainId。RPC URL 是公开的（`GET /config` 会返回它，agent 的启动日志也会打印它），所以不能内嵌凭据；见 `.env.example` |
| `ATTESTOR_AGENTIC_ID_ADDR` | AgenticID 合约地址 |
| `ATTESTOR_VERIFIED_FEEDBACK_ADDR` | 绑定该 AgenticID 的 VerifiedFeedbackRegistry **proxy**。在 `GET /config` 公布，并作为 ServeProof validator 以 `VERIFIED_FEEDBACK_ADDR` 注入每个新容器。留空或为零地址 ⇒ `/config` 不公布该地址，容器拿到空值，因而不发 `X-Agent-Proof`；填了但不是地址则启动失败，其 `getIdentityRegistry()` 不是 `ATTESTOR_AGENTIC_ID_ADDR` 也启动失败（worker 和 api 启动时各读一次）。容器 env 只在创建时写入，改值需要逐个重建 agent（owner 签名的 `/reset`）|
| `ATTESTOR_CANONICAL_8004_ADDR` | 官方 ERC-8004 IdentityRegistry（可选；按 chainId 自动选——主网 `0x8004A169…`、测试网 `0x8004A818…`）|
| `ATTESTOR_TAPP_REGISTRY_ADDR` | TappRegistry 合约地址 |
| `ATTESTOR_PRIORITY_FEE_GWEI` / `ATTESTOR_MAX_FEE_GWEI` | EIP-1559 小费和费用上限，单位 gwei（默认 2 / 10；Galileo 需要 1000 / 2000，见 `QUIRKS.md` 的 "Gas prices"）。交易停住时，worker 自己最多出到费用上限的三倍（见上文“钱包”）|
| `ATTESTOR_SAVES_A_DAY` | 24 小时内这个钱包最多为所有 agent 付多少次提交（默认 2000），上了链的每 75 万 gas 算一次。一个 agent 最多用五分之一，至少 20 次。超过后只收正在停止的容器的最后一笔（见上文“agent 的提交”）。按钱包一天付得起的数来设 |

### Tapp 身份 + KMS

| env | 含义 |
|---|---|
| `ATTESTOR_APP_ID` | attestor 自己在 TappRegistry 注册的 appId |
| `ATTESTOR_KMS_APP_ID` / `ATTESTOR_SANDBOX_APP_ID` | attestor 派生密钥所用的 KMS，以及用链上预存付款时的 sandbox provider。用预存付款的钱包需要 ack 这个 provider 的 app |
| `ATTESTOR_TAPP_IP` / `ATTESTOR_TAPP_PORT` | tapp-server 本地 gRPC 端点（稳定 app signer 与按 `material` 逐 seal 派生的 KMS key；生产签名与身份发现要求本地 socket）；docker 里通过 `host.docker.internal` 解到宿主 |
| `MOCK_TEE` / `MOCK_KMS` | dev mock 开关 |
| `MOCK_APP_PRIVATE_KEY` / `MOCK_APP_ETH_ADDRESS` | `MOCK_TEE=true` 时必填；私钥需推得出地址（启动校验）|
| `MOCK_APP_SECRET` | `MOCK_KMS=true` 时必填，32 字节 hex；三个 binary 必须读到**同一个值**否则派生分叉 |

### Sandbox + SandboxServing

| env | 含义 |
|---|---|
| `ATTESTOR_SANDBOX_PROVIDER_ADDR` | 仅开发覆盖（`MOCK_TEE=true`）；生产按 sandbox appId 发现 app_signer |
| `ATTESTOR_SANDBOX_BROKER_APP_ID` / `ATTESTOR_SANDBOX_BROKER_URL` | 沙箱 broker 的 TappRegistry app id 和 URL，两值同设同空。设置后，owner 也可以从 0G 账户付费买沙箱：attestor 认证 broker 的 app signer 后替 owner 下单，并按它公开的 provider 清单决定哪些 provider 能承载 agent。非 `MOCK_TEE` 时 URL 必须是 `https`，且不能带账号、查询串或 fragment。broker 不可用不影响 api 或 worker 启动 |
| `ATTESTOR_SANDBOX_IMAGE_HASHES` | JSON 对象，快照名 → `sha256:<64 位十六进制>`。创建时若命名了这里的快照，订单改为向 broker 指定该镜像而不是名字，这样所有提供此镜像的 provider 都能承载。运维说明见 [docs/sandbox-broker.md](docs/sandbox-broker.md) |
| `ATTESTOR_ACCOUNT_URL` / `ATTESTOR_ACCOUNT_SIGNIN_DOMAIN` / `ATTESTOR_STORAGE_V2_RELAYER` / `ATTESTOR_STORAGE_V2_PAYOUTS` | 用 0G 账户付 agent 的存储费时要连的地方，四个一起设或都不设：账户服务的 URL；登录文本里写的域名；存储服务的 URL，每把 key 都给发往它的请求签名；标明是哪一套部署的合约地址（它在被签名的内容里，从不以 relayer 说的为准）。两个 URL 必须是 `https`，只有回环地址可以用 `http`。设置后，owner 可以用 0G 账户给 agent 开亲情卡（[docs/storage-accounts.md](docs/storage-accounts.md)）；不设时，所有 agent 照旧存储 |
| `ATTESTOR_STORAGE_CARD_MICROS` | 开卡的人没写金额时，一张卡每月的额度（默认 1,000,000 micro-USD）。这个额度也限制 agent 能存多少：每 GiB 每月 50,000 micro-USD 时是 20 GiB |
| `ATTESTOR_SANDBOX_SERVING_ADDR` | SandboxServing 合约地址（前端 deploy gate 查 owner 余额 ≥ 0.1 OG 用）|
| `ATTESTOR_SANDBOX_ENDPOINT` | Dev-only locator; production uses the authorized on-chain HTTPS URL |
| `ATTESTOR_SANDBOX_SNAPSHOT` | 新 agent 容器创建时用的 sealed runtime snapshot，命名为 `agentdna-base-<镜像 digest 的前 8 位十六进制>`。版本换了镜像时指向新快照（[`RELEASING.zh.md`](../RELEASING.zh.md) §4）|
| `ATTESTOR_SANDBOX_PUBLIC_PORTS` | 逗号分隔的公开端口白名单（0g-sandbox#57）。设置后 sandbox create 会带上 `publicPorts`，只有名单内端口对外可达，其余回落到 Daytona 认证。必须包含 agent 服务端口（8080）。留空 = 全端口公开——在 provider 切到 0g-daytona fork 镜像之前，这是唯一安全的取值 |
| `ATTESTOR_SUPPORTED_FRAMEWORKS` | `ATTESTOR_FRAMEWORKS` 的旧版回退（只有名字）。`ATTESTOR_FRAMEWORKS` 写 agent 运行的框架 `0g-harness[:image]`（见 `.env.example`）——记在每个新部署行上，并经 `GET /config` 提供。不设/为空 = `0g-harness` 跑在 `ATTESTOR_SANDBOX_SNAPSHOT` 上，应当这样设。两者中出现 `dsh` 或已下线的 `openclaw`、`hermes`、`prime-agent` 都会让启动失败 |
| `ATTESTOR_SECRET_ENV_ENABLED` | 显式开启（`true`/`1`/`on`/`yes`）。开启后 `GET /config` 公布 `secret_env_scheme`，SDK 在 start/reset/retry 时把推理 key 加密给 agentSeal 公钥，而不是明文签进 envelope。只有当 `ATTESTOR_SANDBOX_SNAPSHOT` / `ATTESTOR_FRAMEWORKS` 里所有镜像都能读 `SEAL_SECRET_ENV` 时才开启。默认关闭 |
| `ATTESTOR_PUBLIC_URL` | attestor 自己的外网 URL，注入到 sandbox 容器的 `ATTESTOR_URL`（去掉末尾 `/`）；要让容器能 POST `/provision` 和 `/status` 回来 |
| `MOCK_SANDBOX` | dev mock 开关；`true` 时不真起容器、只 log |

从把 harness 框架叫作 `dsh` 的版本升级时：在同一次升级里把 `ATTESTOR_FRAMEWORKS` 中的该项改名为 `0g-harness`，并指向 0g-harness 镜像。启动时会把所有 `dsh` 部署行改名为 `0g-harness`，并拒绝仍写着 `dsh` 的配置，两者不会不一致。

LEGACY(framework-migration)：已下线框架（openclaw、hermes、prime-agent）上的 agent 继续在自己的容器上运行，直到下一次新建容器（reset、首次 start、retry）：新容器跑 0g-harness 并转换它的数据（`docs/framework-migration.zh.md`）；`/reset`、`/start` 以及新建了容器的 `/retry` 会在部署行上记下 `0g-harness`（`crates/shared/src/retired_frameworks.rs`）。operator 为这种 agent 新建容器时用 0g-harness 的镜像。

attestor 与已配置 sealed 镜像统一发布。`/config.inference_capabilities` 根据本版本及已有 framework/snapshot 配置自动生成，不另设能力 ENV。provider 运维写入由 `ATTESTOR_TAPP_REGISTRY_ADDR` 中 `ATTESTOR_APP_ID` 的实时 owner 授权，见 [上线流程](../sdk/typescript/PROVIDERS.zh.md)。

### Storage（0g-storage）

| env | 含义 |
|---|---|
| `ATTESTOR_STORAGE_INDEXER` | 0g-storage indexer URL（dataKey 加密包上传目标）。它是公开的（记进每个 iData 条目的链上 `dataDescription`，agent 的启动日志也会打印它），所以不能内嵌凭据；见 `.env.example` |
| `ATTESTOR_STORAGE_FLOW_ADDR` | 登记文件的合约（0G Storage v1 的 Flow）。attestor 的钱包在那里付钱，而合约地址是由存储节点报出来的：报出另一个地址的节点会被拒绝。不设时用代码里按链编号写好的地址：testnet `0x22e03a6a89b950f1c82ec5e74f8eca321a105296`，mainnet `0x62d4144db0f0a6fbbaeb6296c785c71b3d57c526`；其他链不设则接受任何地址。0G Storage 换合约时用这一项改。一个文件最多付 0.1 0G（32 MB 的文件是 0.004） |
| `MOCK_STORAGE` | `true` 用 keccak256 替代真 merkle root，不上传；`false` 走真 SDK（稳定 app signer 需要所配置 0G 链上的 gas）|

### 数据库 / 进程

| env | 含义 |
|---|---|
| `ATTESTOR_DB_URL` | Postgres 连接串 |
| `ATTESTOR_BIND` | HTTP listen，默认 `0.0.0.0:8080` |
| `ATTESTOR_JOB_RETENTION_SECONDS` | 完成 / 失败 job 的保留时长（sweep 周期性清理），默认 3600 |
| `ATTESTOR_INDEXER_START_BLOCK` | indexer 首次扫描起点；空 → `latest-128` |
| `RUST_LOG` | 日志 filter |

### owner 通知

| env | 含义 |
|---|---|
| `ATTESTOR_NOTIFY_RESEND_API_KEY` / `ATTESTOR_NOTIFY_FROM` | 通过 Resend 的 HTTP API 发邮件。两者都设置时：登记了地址（`POST /credentials/notify`）的 owner，在 agent 的凭据待办数量上升时、凭据 `expires_at` 前一周，以及有版本要求其 agent 迁移时（版本发布时一封，过渡期最后 7 天一封）收到邮件（每小时检查）。凭据邮件只写明是哪个 agent、有几条，不包含 agent 写的内容。任一为空则不发邮件 |
| `ATTESTOR_NOTIFY_COOLDOWN_SECONDS` | 同一个 agent 两封邮件之间的最短间隔（秒）。默认 600 |

### 版本发布

| env | 含义 |
|---|---|
| `ATTESTOR_RELEASES_FILE` | 发布记录文件的路径（见[发布通知](#发布通知)）。文件变了会重新读取；解析不了时记日志，继续用上一份有效内容。为空：没有发布记录 |

### Agent runtime URL 拼装

容器对外 URL 形如 `http://<port>-<sandbox_id>.<proxy_addr><path>`，下面四项决定 path / port：

| env | 含义 |
|---|---|
| `ATTESTOR_SANDBOX_PROXY_ADDR` | sandbox proxy 的公共域名（nip.io 风格，如 `sandbox.example:4000`）|
| `ATTESTOR_AGENT_SERVE_PORT` + `ATTESTOR_AGENT_SERVE_PATH` | agent 对外服务入口（写进链上 tokenURI 作为 AgentCard `url`，**8004 里 "A2A" 指 AgentCard 本身、不是这个 path**，所以这里别用 "A2A" 名字）|
| `ATTESTOR_AGENT_DASHBOARD_PORT` + `ATTESTOR_AGENT_DASHBOARD_PATH` | owner-only operator dashboard 入口（deploy console 用）|

### AgentCard 资源（Ali OSS）

| env | 含义 |
|---|---|
| `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` | OSS 凭证；空就 deploy 失败 |
| `OSS_BUCKET` / `OSS_REGION` | bucket + 区域 |
| `OSS_KEY_PREFIX`（可选）| 默认 `0x<AGENTIC_ID_ADDR>`，按合约地址 namespace |

## 测试

```bash
cargo test --workspace              # 全量
cargo test -p attestor-shared       # 单 crate
```

所有测试都在内联 `#[cfg(test)]` 模块里（没有独立的 `tests/` 目录，
`--test '*'` 匹配不到任何东西），用 InMemory 实现（`mocks.rs`）绕过
Postgres / chain / sandbox 依赖，单测从 6s 起。

完整回归流程（本地全 mock、testnet 实测、故障速查表）见
[TESTING.md](TESTING.md)——`scripts/e2e.sh` 负责部署，
`scripts/verify-agent.sh` 负责验证。

实测脚本从部署记录或 SDK 获取容器 URL，并以 owner 身份读取启动日志。
CLI smoke 使用临时配置目录。clone/transfer 测试把生成的钱包私钥保存到
临时目录（或 `TEST_ARTIFACT_DIR` 下），文件权限为 `0600`，便于失败后恢复
测试资产；测试结束后应停止对应容器。

稳定应用身份、生产合约迁移与 TEE TLS 部署见 [APP_IDENTITY.zh.md](APP_IDENTITY.zh.md)。
