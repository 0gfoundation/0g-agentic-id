// Settings: the image's defaults, overridable from the environment (tests and
// dev deploys use the overrides).
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

const env = process.env
export const CHROMIUM = env.BROWSER_LIVE_CHROMIUM || '/usr/bin/chromium'
export const PLAYWRIGHT_MCP = env.BROWSER_LIVE_PLAYWRIGHT_MCP || 'playwright-mcp'
export const STATE_DIR = env.BROWSER_LIVE_STATE_DIR || '/tmp/browser-live'
export const OUTPUT_DIR = join(homedir(), 'browser-output')
export const CREDENTIAL_CA = env.NODE_EXTRA_CA_CERTS || '/etc/seal/credential-ca.pem'

// The browser shows on a VNC X display the owner's page streams.
export const SCREEN = { w: 1280, h: 800 }
export const DISPLAY_NUM = Number(env.BROWSER_LIVE_DISPLAY || 99)
export const VNC_PORT = Number(env.BROWSER_LIVE_VNC_PORT || 5999)
export const XVNC = env.BROWSER_LIVE_XVNC || '/usr/bin/Xtigervnc'
// PROTOTYPE: a packed TigerVNC (vnc-bundle.tgz next to the script) when the image has none.
export const VNC_BUNDLE = env.BROWSER_LIVE_VNC_BUNDLE || join(dirname(process.argv[1] || '.'), 'vnc-bundle.tgz')
export const NO_VNC = !!env.BROWSER_LIVE_NO_VNC
export const HEADED = !!env.BROWSER_LIVE_HEADED

// Chromium's DevTools port, on loopback, for this server's own reads and input.
export const CDP_PORT = Number(env.BROWSER_LIVE_CDP_PORT || 9339)

// The owner's page: one standing link (the standby page), and each hand-off on it.
export const ROUTE = '/api/browser-live'
export const OWNER_LINK_MS = 12 * 60 * 60 * 1000 // from the link's last use
export const HANDOFF_MS = 20 * 60 * 1000
// A hand-off the owner leaves untouched (no pointer or key on its page) this long
// comes back to the agent: the owner is away, so the agent does not sit out
// the whole HANDOFF_MS (11-30: four hand-offs ran 20 min each with nobody there).
export const AWAY_MS = Number(env.BROWSER_LIVE_AWAY_MS || 5 * 60 * 1000)
// How often saved logins are checked against the live browser and renewed when the site changed them.
export const RENEW_MS = Number(env.BROWSER_LIVE_RENEW_MS || 5 * 60 * 1000)
export const WATCHING_MS = 6000 // the page polls about every 0.7 s; quiet longer than this = not watching

// Identity sources and egress.
export const AGENT_SEAL = env.AGENT_SEAL || ''
export const AGENT_PUBLIC_URL = (env.AGENT_PUBLIC_URL || '').replace(/\/$/, '')
export const AGENT_DOC = env.SEAL_AGENT_DOC || '/run/seal-agentdoc.md'
export const SIGN_SOCK = env.SEAL_SIGN_SOCK || ''
// sealed's credential sockets: web logins (this browser's logins, kept in the
// owner's credential set so a restart or a new sandbox starts logged in).
export const CRED_SOCK = env.SEAL_CRED_SOCKET || ''
export const CRED_REVEAL_SOCK = env.SEAL_CRED_REVEAL_SOCKET || ''

export const log = (m) => process.stderr.write(`browser-live ${new Date().toISOString().slice(11, 19)}: ${m}\n`)
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
export const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => { throw new Error('timed out') })])
