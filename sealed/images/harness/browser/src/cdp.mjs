// DevTools: one browser-level connection with flat sessions per page, and our
// own isolated worlds for the few values read with script (the page cannot see them).
import { CDP_PORT } from './config.mjs'

// The agent's tab: the one Playwright acts on (its current tab), which is not
// always the newest: a page a click opens beside it stays in the background
// for Playwright until the agent selects it. Playwright's results name that
// tab's URL (noteAgentTab); it is matched to a page target as soon as it is
// named, and that target stays the agent's tab while it is open (its URL
// moves on with redirects and checks). Until one is named, or once it is
// closed: the newest page that is not blank.
const agentTab = { targetId: '', url: '' }
// The current tab's URL in a Playwright MCP result: its "### Page" section,
// or the "(current)" line of a tab list. '' when it names none.
export function currentTabUrl(text) {
  const t = String(text || '')
  const m = t.match(/^### Page\n- Page URL: (\S+)$/m) || t.match(/^- \d+: \(current\) \[.*\]\((\S+)\)/m)
  return m ? m[1] : ''
}
// pages: page targets, oldest first. -> the agent's.
export function pickAgentPage(pages, tab = agentTab) {
  if (tab.url) {
    const same = pages.filter((p) => p.url === tab.url)
    if (same.length) tab.targetId = (same.find((p) => p.targetId === tab.targetId) || same.at(-1)).targetId
    tab.url = ''
  }
  return pages.find((p) => p.targetId === tab.targetId) || pages.filter((p) => p.url !== 'about:blank').at(-1) || pages.at(-1)
}
// After each Playwright result (the agent's and this server's own calls).
export async function noteAgentTab(text) {
  const url = currentTabUrl(text)
  if (!url) return
  agentTab.url = url
  try { await (await cdp()).page() } catch {} // match it now, before its URL moves on
}

let conn = null
export async function cdp() {
  if (conn && conn.ws.readyState === 1) return conn
  let v
  try { v = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).json() }
  catch { throw new Error('the browser is not open yet: open a page with the browser tools first') }
  const ws = new WebSocket(v.webSocketDebuggerUrl)
  const pending = new Map(); const attached = new Map(); let id = 0
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('cannot reach the browser DevTools port')) })
  ws.onmessage = (ev) => {
    const m = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString())
    if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(m.error.message)) : p.res(m.result) }
  }
  ws.onclose = () => { for (const p of pending.values()) p.rej(new Error('browser connection closed')); pending.clear(); attached.clear(); worlds.clear() }
  conn = {
    ws,
    call: (method, params = {}, sessionId) => new Promise((res, rej) => {
      const n = ++id; pending.set(n, { res, rej })
      ws.send(JSON.stringify({ id: n, method, params, ...(sessionId ? { sessionId } : {}) }))
      setTimeout(() => { if (pending.has(n)) { pending.delete(n); rej(new Error(`${method} timed out`)) } }, 15000)
    }),
    // The page the agent is on (pickAgentPage), or the page targetId when it is open.
    async page(targetId) {
      const { targetInfos } = await this.call('Target.getTargets')
      const pages = targetInfos.filter((t) => t.type === 'page' && !t.url.startsWith('devtools://'))
      const t = (targetId && pages.find((p) => p.targetId === targetId)) || pickAgentPage(pages)
      if (!t) throw new Error('no open page: open a page with the browser tools first')
      if (!attached.has(t.targetId)) attached.set(t.targetId, (await this.call('Target.attachToTarget', { targetId: t.targetId, flatten: true })).sessionId)
      return { ...t, sessionId: attached.get(t.targetId), targetInfos }
    },
  }
  return conn
}

const worlds = new Map() // `${session} ${frameId}` -> context id
export async function inWorld(c, s, frameId, fn) {
  const key = `${s} ${frameId}`
  const ctx = async () => { if (!worlds.has(key)) worlds.set(key, (await c.call('Page.createIsolatedWorld', { frameId, worldName: 'browser-live' }, s)).executionContextId); return worlds.get(key) }
  try { return await fn(await ctx()) } catch { worlds.delete(key); return fn(await ctx()) }
}
