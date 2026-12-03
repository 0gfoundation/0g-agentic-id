// The tools this server adds to Playwright's: the owner's standby page and
// hand-offs, the log of checks met, and saved logins.
import { readRecords } from './checks.mjs'
import { cdp } from './cdp.mjs'
import { ensureOwnerLink, live, noticeFor, startFull, statusText, waitForEnd, waitForOwner, watching } from './owner.mjs'
import { credAvailable, webLogins } from './cred.mjs'
import { deleteSession, listSessions, saveSession } from './sessions.mjs'
import { saveToWebLogin } from './weblogin.mjs'

const WAIT_MAX = 50 // s per call, under the harness's tool timeout

export const TOOLS = {
  browser_owner_link: {
    description: 'Your owner\'s standby page for this browser: a link that stays the same while it is used (it stops working after 12 hours unused). While they keep it open, every human check (and any whole-browser hand-off) shows up on it at once, with a sound, so nothing waits for your questions. Give it to your owner in a needs-input question before steps likely to meet a human check (sign-ups, logins, checkouts), then call browser_wait to wait until they have it open. Says whether they have it open now.',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const l = await ensureOwnerLink()
      return [`Standby page for your owner: ${l.url}`, l.registered ? '' : '(not registered as an agent service: no sign socket; it works only inside this sandbox)',
        l.watching ? 'Your owner has it open now.' : 'Your owner does not have it open now. Ask them to open it and keep it open (needs-input), then call browser_wait to wait for them.'].filter(Boolean).join('\n')
    },
  },
  browser_wait: {
    description: `Wait, up to ${WAIT_MAX} s per call, while a human check or the whole browser is with your owner; returns as soon as it is done. With nothing handed over, waits for your owner to open the standby page instead. Call it again while it says it is still waiting.`,
    inputSchema: { type: 'object', properties: { seconds: { type: 'number', description: `At most ${WAIT_MAX}` } } },
    async run({ seconds }) {
      const ms = Math.max(1, Math.min(WAIT_MAX, Number(seconds) || WAIT_MAX)) * 1000
      if (live()) { await waitForEnd(ms); return live() ? `Still with your owner.\n${statusText()}` : statusText() }
      if (!watching()) return (await waitForOwner(ms)) ? 'Your owner has the standby page open now.' : 'Your owner has not opened the standby page yet.'
      return `Nothing is handed over, and your owner has the standby page open.\n${statusText()}`
    },
  },
  browser_handoff: {
    description: 'Hand this whole browser to your owner, on their standby page, for a step they must drive themselves: a login with their own account, a payment or consent confirmation, or a human check your browser cannot hand over box-only (it tells you with a POSSIBLE HUMAN CHECK note). Not for the human checks it hands over box-only by itself. Your browser tools are paused until they press Done; call browser_wait meanwhile. To log in with a password your owner keeps as a credential, you need no hand-off: type [[credential:<name>]] in the password field and submit; sealed fills the real password on its way out, only for the hosts the credential allows. If there is no such credential yet, never ask for the password in chat: submit the form once with the placeholder, find with the network requests tool the host the login request went to and the field that carried the password (a top-level JSON or form field), and give your owner the exact command to run, `0g-agentdna cred <agent> set <name> host=<host> body=<field>` (they type the password at its hidden prompt), or ask for it with an add request.',
    inputSchema: { type: 'object', properties: { reason: { type: 'string', description: 'One line for your owner: what to do, e.g. "Log in with your company account, then press Done."' } }, required: ['reason'] },
    async run({ reason }) {
      let host = ''
      try { const p = await (await cdp()).page(); host = new URL(p.url).host || p.url } catch {}
      const h = await startFull(reason, host)
      h.notified = true
      return noticeFor(h)
    },
  },
  browser_handoff_status: {
    description: 'The standby link and whether your owner has it open; whether a human check or the whole browser is with them now, or how the last hand-off ended.',
    inputSchema: { type: 'object', properties: {} },
    async run() { return statusText() },
  },
  browser_checks: {
    description: 'The human checks this browser has met, newest last: a known check handed to your owner box-only, the whole browser handed over, or a page that looked like a check this browser cannot hand over box-only; and how each ended.',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const rows = readRecords(30)
      if (!rows.length) return 'No human checks met yet.'
      return rows.map((e) => `${e.at} ${e.kind}${e.event ? ' ' + e.event : ''} ${e.host || ''}${e.provider ? ' (' + e.provider + ')' : ''}${e.outcome ? ': ' + e.outcome : ''}${e.why ? ' (' + e.why + ')' : ''}${e.secs != null ? ' after ' + e.secs + ' s' : ''}${e.looks ? ': ' + e.looks : ''}${e.reason ? ': ' + e.reason : ''}`).join('\n')
    },
  },
  browser_session_save: {
    lock: true,
    description: 'Save this browser\'s login to a site under a name, so that every new browser context starts logged in to it. Call it right after a successful login, on a page of that site. When your owner has given you a web login of that name (seal_credentials lists it, use "browser"), sealed keeps it: it survives restarts and new sandboxes. Otherwise it is kept in this sandbox only. Values are never shown; the reply lists counts only.',
    inputSchema: { type: 'object', properties: { name: { type: 'string', description: 'Lowercase name for this login, e.g. "supabase" (a web login\'s name, when you have one)' }, domains: { type: 'array', items: { type: 'string' }, description: 'For a sandbox-only save: cookie domains to keep (default: the page\'s site, e.g. supabase.com). A web login keeps its own sites.' } }, required: ['name'] },
    async run({ name, domains }) {
      const entry = credAvailable() ? (await webLogins()).find((e) => e.name === name) : null
      if (entry) {
        const r = await saveToWebLogin(entry)
        return `Saved login "${name}" in sealed (your owner's web login for ${entry.sites.join(', ')}): ${r.cookies} cookies and ${r.keys} localStorage items, ${r.bytes} bytes${r.dropped.length ? `; left out ${r.dropped.length} items that are not a login (analytics, caches) or too big` : ''}. It survives restarts and new sandboxes; new browser contexts start with it (after browser_close, the next page you open is logged in).`
      }
      const r = await saveSession(name, domains)
      const keep = credAvailable()
        ? `Kept in this sandbox only, until it restarts. To keep it for good, ask your owner for a web login: seal_credential_request with op "add", name "${name}", site "${r.site[0]}" (they define it), then save again.`
        : 'Kept in this sandbox only, until it restarts.'
      return `Saved login "${name}": ${r.cookies} cookies for ${r.site.join(', ')} and ${r.keys} localStorage keys for ${r.origin} (${r.bytes} bytes). New browser contexts start with it: after browser_close, the next page you open is logged in. ${keep}`
    },
  },
  browser_sessions: {
    description: 'List the saved logins: your owner\'s web logins sealed keeps, and the ones kept in this sandbox only (names, sites, when saved; never values).',
    inputSchema: { type: 'object', properties: {} },
    async run() {
      const web = credAvailable() ? await webLogins().catch(() => []) : []
      const lines = web.map((e) => `${e.name} (web login, kept by sealed): ${e.sites.join(', ')}, ${e.logged_in_at ? `saved ${new Date(e.logged_in_at * 1000).toISOString()} by ${e.saved_by === 'owner' ? 'your owner' : 'you'}` : 'no login saved yet'}`)
      for (const s of listSessions()) lines.push(`${s.name} (this sandbox only): ${(s.site || []).join(', ')}, saved ${s.savedAt}, ${s.cookies?.length || 0} cookies, ${(s.origins || []).reduce((n, o) => n + (o.localStorage?.length || 0), 0)} localStorage keys`)
      return lines.length ? lines.join('\n') : 'No saved logins.'
    },
  },
  browser_session_delete: {
    description: 'Delete a login saved in this sandbox only. Your owner\'s web logins are theirs: they disconnect one with their CLI.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
    async run({ name }) {
      const web = credAvailable() ? (await webLogins().catch(() => [])).some((e) => e.name === name) : false
      const gone = deleteSession(name)
      if (web) return `"${name}" is your owner's web login: sealed keeps it until they disconnect it (\`0g-agentdna cred <agent> disconnect ${name}\`).${gone ? ' The sandbox-only copy is deleted.' : ''}`
      return gone ? `Deleted saved login "${name}".` : `No saved login named "${name}".`
    },
  },
}
