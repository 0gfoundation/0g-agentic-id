# sealed-browser-mcp

[中文](README.zh.md)

The 0g-harness image's browser for the owner's agent: a DSH stdio MCP server, off until the owner lists it in the agent's settings:

```json
"others": { "mcpServers": [{ "serverName": "browser", "transport": "stdio", "command": "sealed-browser-mcp" }] }
```

It runs the image's Playwright MCP server on the image's Chromium, behind sealed's credential proxy (a `[[credential:<name>]]` typed into a page is filled only for the hosts and positions the owner allowed), and adds what an agent needs from its owner:

- **Human checks, box-only.** After each browser action, and every 1.5 s while the agent is active, it looks for a check from a known provider (Cloudflare Turnstile, hCaptcha, reCAPTCHA, Arkose) on the agent's tab: the one Playwright acts on, which a page opened beside it (a sign-up's popup) does not replace until the agent selects it. One still waiting for a person after 2.5 s goes to the owner, its tab brought to the front; a Cloudflare widget waits for a person only while it shows its checkbox (one checking by itself, with a spinner, or done, is left alone): their page shows only that box, only left clicks inside it reach the browser, the agent's browser tools pause, and the hand-off ends by itself when the check passes or goes. The token stays in this browser, on the site's page. A page that only looks like a check (a slider, a puzzle of another provider), and still does 4 seconds later with no known check loaded, is not handed over; the agent is told, and can hand over the whole browser. reCAPTCHA's corner badge does not count as one: it never asks a person anything, and when reCAPTCHA does, its challenge is a check handed over box-only.
- **The standby page.** One link for the owner, valid until it goes 12 hours unused (the page open or a hand-off on it is use), also across restarts of this server (a bearer link): kept open, every hand-off shows up on it at once, with a sound, so nothing waits on the agent's questions. A hand-off lasts up to 20 minutes, but one the owner leaves untouched for 5 minutes (`BROWSER_LIVE_AWAY_MS`, from the start or from their last pointer or key on its page, in the box or on the page around it) comes back to the agent: the owner is away, and the agent is told to carry on with other work and come back to that step later; for 10 minutes, acting on that page (the same site and path, whatever its query) does not hand its check over again. The page reloads itself when this server restarts, so it runs the server's own page script.
- **The whole browser**, for steps the owner drives: a login with their own account, a payment, a check it cannot hand over box-only. It shows the agent's tab in front (an owner login, its own tab at the site). The agent's tools pause until the owner presses Done. The pause is the agent's browser server's own: the agent's shell can still reach Chromium's DevTools port.
- **Saved logins.** Every new browser context starts with them. The owner's web logins are kept by sealed across restarts and new sandboxes ([CREDENTIALS.md](../../../CREDENTIALS.md#web-logins)): the agent saves its own login into one (`browser_session_save <name>`), or the owner logs in with `0g-agentdna cred <agent> connect <name> site=<domain>`: in a browser on their own computer, whose login of the sites the CLI sends to sealed sealed to the agent (this server installs it on sealed's `browser_saved`), or on the standby page. A saved login is kept up to date: every 5 minutes (`BROWSER_LIVE_RENEW_MS`) and before this server stops, one the site changed (a rotated token) is renewed in sealed. A saved login keeps the cookies the browser sends to the sites (a parent domain's domain cookies too: `.slack.com` for `app.slack.com`) and the localStorage items that look like a login, within sealed's 16 KiB (a Supabase dashboard login: 124 KB in the browser, under 6 KB kept). Over the cap, cookies that are no login go too, until it fits: analytics, ads and consent cookies a page's script set and a CDN's first, then other cookies a page's script set, the longest-lived first; other HttpOnly cookies (whatever their name: `sentrysid` is Sentry's own login) and cookies named like a login stay (after a Databricks sign-up the browser held 60 of its cookies, over the cap; 37 were analytics, and with the other 23 the agent stayed logged in across a restart). Logins of other sites are kept in this sandbox only.

The screen is TigerVNC's X server on loopback; the owner's page streams it with noVNC through a filter that, for a check, passes only pointer events inside the box and screen updates of the box, and drops keys and the clipboard. Without an X server the page falls back to polled screenshots. While the owner has the browser on it, the page is laid out at the window's own size: a size the agent set (`browser_resize`) comes back when the hand-off ends, and a check the new layout leaves out of view is scrolled into it.

## Tools

| Tool | |
|---|---|
| `browser_owner_link` | the standby link, and whether the owner has it open |
| `browser_wait` | wait (up to 50 s a call) while a check or the browser is with the owner, or for the owner to open the page |
| `browser_handoff` | hand the whole browser to the owner, with one line saying what to do |
| `browser_handoff_status` | the link, the owner's presence, the hand-off now or how the last one ended |
| `browser_checks` | the checks met so far and how each ended |
| `browser_session_save` / `browser_sessions` / `browser_session_delete` | saved logins (a web login's name saves into it) |

plus Playwright MCP's own tools.

## The owner's page

Agent-service routes on sealed's `:8080` (registered on the sign socket, kept beside other services, and put back within 15 s while the link lasts when the agent's own registration leaves them out): `GET /api/browser-live` (the page), `/state`, `/events` (WebSocket: state pushed as it changes; an open socket is the owner's presence), `/ws` (the VNC stream), `/frame` (screenshots; refused for a human check when the live view is on), `POST /input` (Done and give-up name the hand-off they are for). Each takes the link's token. When the owner changes (sealed's `cleared`), the link is retired, the hand-off on it ends and the browser context closes.

## Modules

`src/`: `main` (wiring), `config`, `display` (the X server), `playwright` (the child), `relay` (MCP between the harness and Playwright), `cdp` (DevTools), `checks` (finding checks, the log), `auto` (when to hand over), `owner` (the link, hand-offs, the page's server), `rfb` (the box filter), `input` (screenshot-mode input), `services` (agent-service routes), `identity` (the agent's AgentDNA card: name, avatar, id; read again until it loads, and an open standby page shows it when nothing is handed over), `sessions` (saved logins), `cred` (sealed's credential sockets), `weblogin` (web logins), `tools`. `ui/` is the page; `vendor/` holds noVNC's RFB client (MPL-2.0, `vendor/novnc-LICENSE.txt`).

## Tests

```bash
BROWSER_LIVE_STATE_DIR=$(mktemp -d) node --test test/unit.test.mjs test/services.test.mjs   # no browser
BROWSER_LIVE_PLAYWRIGHT_MCP=<playwright-mcp> node test/live.mjs      # Mac, screenshot mode, against the providers' test sitekeys
node test/live.mjs vnc                                               # a Debian container with chromium, playwright-mcp and tigervnc
CREDSOCK=<credsock.test> node test/weblogin.mjs vnc                  # web logins, against sealed's credential code
```

`credsock.test` is sealed's credential tests built for that container (`cd sealed && CGO_ENABLED=0 GOARCH=amd64 go test -c -o credsock.test ./internal/credentials/`): its `TestServeSocketsForBrowserE2E` serves the credential sockets. `node test/preview.mjs <port> <screen.png> <card.json>` serves the page with made-up states, for its design. `ESBUILD=<esbuild> node build.mjs` bundles everything into one file (`dist/browser-live.mjs`) for trying a change on a running agent.
