#!/usr/bin/env node
// sealed-browser-mcp: the 0g-harness image's browser for the owner's agent, a
// DSH stdio MCP server the owner turns on in the agent's settings:
//   others.mcpServers: [{"serverName":"browser","transport":"stdio","command":"sealed-browser-mcp"}]
//
// It runs the image's Playwright MCP server on the image's Chromium (behind
// sealed's credential proxy) and adds what an agent needs from its owner:
//
//   - Human checks, box-only. A CAPTCHA / "verify you are human" box from a
//     known provider is spotted after each browser action and handed to the
//     owner: their page shows only that box, only clicks inside it reach the
//     browser, the agent's browser tools pause, and the hand-off ends by itself
//     when the check is done. The token it mints stays in this browser, on the
//     site's page, where the site expects it.
//   - The standby page. One link for the owner to keep open: every hand-off
//     shows up there at once, so nothing waits on the agent's questions.
//   - Whole-browser hand-offs, for steps the owner must drive (a login with
//     their own account, a check this server cannot hand over box-only).
//   - Saved logins, which every new browser context starts with: the owner's
//     web logins, kept by sealed across restarts (the agent saves its own
//     login into one, or the owner logs in with `cred <agent> connect`, in a
//     browser on their own computer or on the standby page), and sandbox-only
//     ones.
//
// Modules: config, display (VNC screen), playwright (the child), relay (MCP),
// cdp (DevTools), checks (finding checks, the log), auto (when to hand over),
// owner (standby link, hand-offs, the page's server), rfb (the box filter),
// input, services (agent-service routes), identity (AgentDNA card), sessions,
// cred (sealed's credential sockets), weblogin (web logins), tools.
import { log, sleep, withTimeout } from './config.mjs'
import { startDisplay, stopDisplay } from './display.mjs'
import { startPlaywright } from './playwright.mjs'
import { relay } from './relay.mjs'
import { noteAgentTab } from './cdp.mjs'
import { TOOLS } from './tools.mjs'
import { afterAction, startWatcher, touch } from './auto.mjs'
import { dropKeptLink, handoff, live, lockText, resumeOwnerLink, setVnc } from './owner.mjs'
import { loadIdentity } from './identity.mjs'
import { unregisterServices } from './services.mjs'
import { checkOwner, loadWebLogins, renewWebLogins, setToolCaller, startRenewing, startWebLogins } from './weblogin.mjs'

const vnc = await startDisplay()
setVnc(vnc)
// Nothing of a previous owner's stays (their standby link, sandbox-only logins), and the web
// logins sealed keeps go into the storage-state file, before Playwright makes a context.
const owner = await withTimeout(checkOwner(), 5000).catch(() => 'unreadable')
await withTimeout(loadWebLogins(), 5000).catch((err) => log(`web logins: ${err.message}`))
const child = startPlaywright({ vnc, extraArgs: process.argv.slice(2) })
const shutdown = (code) => { child.cleanup(); stopDisplay(); unregisterServices().finally(() => process.exit(code)) }
child.on('error', (err) => { log(`cannot start playwright-mcp: ${err.message}`); shutdown(1) })
child.on('exit', (code, signal) => shutdown(code ?? (signal ? 1 : 0)))
// Saved logins are renewed one last time before the browser goes.
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { withTimeout(renewWebLogins(), 5000).catch(() => {}).finally(() => child.kill(sig)) })

const { callTool } = relay(child, {
  tools: TOOLS,
  onCall: touch,
  locked: () => { if (!live()) return null; handoff().notified = true; return lockText() },
  afterAction,
  onResult: noteAgentTab,
})
setToolCaller(callTool)
startWatcher()
startWebLogins()
startRenewing()
// A standby link kept from before a restart is served again only for the same owner.
if (owner === 'same') resumeOwnerLink().catch((err) => log(`standby link: ${err.message}`))
else dropKeptLink()
// sealed did not say whose agent this is: asked again until it does (a
// changed owner then takes the previous one's sandbox-only logins away).
if (owner === 'unreadable') {
  (async () => {
    for (;;) {
      await sleep(15000)
      const now = await withTimeout(checkOwner(), 5000).catch(() => 'unreadable')
      if (now !== 'unreadable') { log(`the owner, read after start: ${now}`); return }
    }
  })()
}
loadIdentity().catch((err) => log(`identity: ${err.message}`))
