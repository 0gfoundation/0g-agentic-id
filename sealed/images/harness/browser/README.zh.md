# sealed-browser-mcp

[English](README.md)

0g-harness 镜像里给 owner 的 agent 用的浏览器：一个 DSH stdio MCP 服务器，默认关闭，owner 在 agent 的设置里加上它才打开：

```json
"others": { "mcpServers": [{ "serverName": "browser", "transport": "stdio", "command": "sealed-browser-mcp" }] }
```

它在镜像的 Chromium 上运行镜像的 Playwright MCP 服务器，流量经 sealed 的凭证代理（在页面里输入的 `[[credential:<名字>]]` 只在 owner 允许的域名和位置上被填入），并加上 agent 需要 owner 帮忙的部分：

- **人机验证，只交验证框。** 每次浏览器操作之后，以及 agent 活跃期间每 1.5 秒，在 agent 的标签页上查找已知服务商的验证（Cloudflare Turnstile、hCaptcha、reCAPTCHA、Arkose）。agent 的标签页是 Playwright 正在操作的那个；旁边新开的页面（比如注册时的弹出页）在 agent 选中它之前不会取代它。2.5 秒后仍在等人处理的验证就交给 owner，并把它所在的标签页切到前面；Cloudflare 的验证框只有显示出勾选框时才算等人处理（自己在验证、转圈的，或者已经有结果的，都不交）：owner 的页面只显示这个框，只有框内的左键点击能到达浏览器，agent 的浏览器工具暂停；验证通过或消失后交接自动结束。验证得到的 token 留在这个浏览器里、网站的页面上。只是看起来像验证的页面（滑块、其他服务商的拼图），4 秒后仍是这样、也没有加载出已知验证的，不会交出，会告诉 agent，agent 可以交出整个浏览器。reCAPTCHA 右下角的小标不算：它从不需要人回答；reCAPTCHA 真要人回答时，弹出的挑战框会按只交验证框的方式交出。
- **待命页。** 给 owner 的一个链接，连续 12 小时不用才失效（页面开着、有交接都算在用），本服务重启后不变（持有链接即可访问）：一直开着的话，每次交接都会立刻出现在上面并有提示音，不用等 agent 提问。每次交接最长 20 分钟；但 owner 5 分钟（`BROWSER_LIVE_AWAY_MS`）没碰（页面上没有鼠标或按键操作，框里框外都算，从交接开始或最后一次操作算起）的交接，交回 agent：owner 不在，agent 会被告知先做别的、过后再回到这一步；10 分钟内在那个页面（网站和路径相同即算，不管网址参数）上操作，不会再把那个验证交出去。本服务重启后待命页会自动刷新，用上服务端的新页面脚本。
- **整个浏览器**，用于 owner 要亲自操作的步骤：用 owner 自己的账号登录、付款、无法只交验证框的验证。交出时 agent 的标签页在最前面（owner 登录时是该网站的那个标签页）。owner 点 Done 之前 agent 的工具暂停。这个暂停是 agent 浏览器服务自己的：agent 的 shell 仍能连到 Chromium 的 DevTools 端口。
- **保存的登录。** 每个新的浏览器上下文都带着它们。owner 的网页登录由 sealed 保存，重启、换新 sandbox 后都还在（[CREDENTIALS.zh.md](../../../CREDENTIALS.zh.md#网页登录)）：agent 把自己的登录存进去（`browser_session_save <名字>`），或者 owner 用 `0g-agentdna cred <agent> connect <名字> site=<域名>` 登录：在 owner 自己电脑上的浏览器里登录，CLI 把它对这些网站的登录状态加密给 agent 后交给 sealed（本服务收到 sealed 的 `browser_saved` 后装上）；或者在待命页上登录。保存的登录会保持最新：每 5 分钟（`BROWSER_LIVE_RENEW_MS`）和本服务停止前，网站改过的登录（比如轮换了 token）会更新到 sealed。保存的登录只留浏览器会发给这些网站的 cookie（包括上级域名的域 cookie，比如 `app.slack.com` 的 `.slack.com`）和看起来与登录有关的 localStorage 项，在 sealed 的 16 KiB 以内（Supabase 控制台的一次登录：浏览器里 124 KB，保存下来不到 6 KB）。超过上限时，与登录无关的 cookie 也会去掉，直到放得下：先去掉页面脚本设置的统计、广告、同意弹窗 cookie 和 CDN 的 cookie，再去掉页面脚本设置的其他 cookie，有效期最长的先去；其余 HttpOnly 的 cookie（不论名字：`sentrysid` 就是 Sentry 自己的登录）和名字像登录的 cookie 一定保留（Databricks 注册后浏览器里有它的 60 个 cookie，超过上限；其中 37 个是统计类的，只留另外 23 个，agent 重启后仍是登录状态）。其他网站的登录只保存在当前 sandbox 里。

屏幕是只监听本机的 TigerVNC X 服务器；owner 的页面用 noVNC 播放它，中间有一层过滤：交验证框时只放行框内的指针事件和框内的画面更新，丢掉按键和剪贴板。没有 X 服务器时，页面退回轮询截图。owner 在屏幕上接手期间，页面按窗口本身的大小排版：agent 用 `browser_resize` 设的尺寸在交接结束后恢复；重新排版后落到视野外的验证框会被滚动进视野。

## 工具

| 工具 | |
|---|---|
| `browser_owner_link` | 待命页链接，以及 owner 是否正开着 |
| `browser_wait` | 验证或浏览器在 owner 手里时等待（每次最多 50 秒），或等 owner 打开页面 |
| `browser_handoff` | 把整个浏览器交给 owner，附一句要做什么 |
| `browser_handoff_status` | 链接、owner 是否在、当前的交接或上一次交接的结果 |
| `browser_checks` | 遇到过的验证和各自的结果 |
| `browser_session_save` / `browser_sessions` / `browser_session_delete` | 保存的登录（用网页登录的名字保存，就存进那条网页登录） |

另外还有 Playwright MCP 自己的工具。

## owner 的页面

sealed `:8080` 上的 agent 服务路由（在签名 socket 上注册，不动其他服务；链接有效期间，agent 自己注册服务时漏掉了它们，15 秒内会补回）：`GET /api/browser-live`（页面）、`/state`、`/events`（WebSocket：状态一变就推送；连接开着即表示 owner 在）、`/ws`（VNC 画面）、`/frame`（截图；开着实时画面时，人机验证不给截图）、`POST /input`（Done 和放弃都会指明是哪一次交接）。都要带链接里的 token。owner 换人时（sealed 的 `cleared`），链接作废，上面的交接结束，浏览器上下文关闭。

## 模块

`src/`：`main`（组装）、`config`、`display`（X 服务器）、`playwright`（子进程）、`relay`（harness 与 Playwright 之间的 MCP）、`cdp`（DevTools）、`checks`（找验证、记录）、`auto`（何时交出）、`owner`（链接、交接、页面服务器）、`rfb`（验证框过滤）、`input`（截图模式的输入）、`services`（agent 服务路由）、`identity`（agent 的 AgentDNA 名片：名字、头像、编号；读不到时会重试，已打开的待命页在没有交接时刷新显示）、`sessions`（保存的登录）、`cred`（sealed 的凭证 socket）、`weblogin`（网页登录）、`tools`。`ui/` 是页面；`vendor/` 是 noVNC 的 RFB 客户端（MPL-2.0，`vendor/novnc-LICENSE.txt`）。

## 测试

```bash
BROWSER_LIVE_STATE_DIR=$(mktemp -d) node --test test/unit.test.mjs test/services.test.mjs   # 不需要浏览器
BROWSER_LIVE_PLAYWRIGHT_MCP=<playwright-mcp> node test/live.mjs      # Mac，截图模式，用各服务商的测试 sitekey
node test/live.mjs vnc                                               # 装有 chromium、playwright-mcp 和 tigervnc 的 Debian 容器
CREDSOCK=<credsock.test> node test/weblogin.mjs vnc                  # 网页登录，对接 sealed 的凭证代码
```

`credsock.test` 是为该容器编译的 sealed 凭证测试（`cd sealed && CGO_ENABLED=0 GOARCH=amd64 go test -c -o credsock.test ./internal/credentials/`）：其中的 `TestServeSocketsForBrowserE2E` 提供凭证 socket。`node test/preview.mjs <端口> <screen.png> <card.json>` 用虚构的状态展示页面，用于设计。`ESBUILD=<esbuild> node build.mjs` 把所有东西打包成一个文件（`dist/browser-live.mjs`），用来在运行中的 agent 上试改动。
