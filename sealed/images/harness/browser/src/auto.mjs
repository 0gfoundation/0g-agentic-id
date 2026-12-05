// When to hand a check to the owner without the agent asking: after each of
// the agent's browser actions, and every 1.5 s while it is using the browser (a
// check can pop up after an action returned). A check that passes by itself
// within 2.5 s (a non-interactive one) is not handed over, nor a Cloudflare
// widget that shows no checkbox (it is checking by itself). A page that only
// looks like a check gets a hint to hand over the whole browser instead.
import { sleep, withTimeout } from './config.mjs'
import { pageKey, record, scanChecks, suspectCheck, waitingCheck, waits } from './checks.mjs'
import { handoff, isQuiet, live, noticeFor, startCheck } from './owner.mjs'

const NO_SCAN = new Set(['browser_close', 'browser_install'])
let lastActivity = 0
export const touch = () => { lastActivity = Date.now() }
const hinted = new Set() // pages already flagged as looking like a check

// After a browser action returned: -> text to add to its result ('' for none).
export async function afterAction(name) {
  touch()
  const notes = []
  if (!NO_SCAN.has(name) && !live()) {
    const f0 = await waitingCheck()
    if (!f0) { const hint = await lookalike(); if (hint) notes.push(hint) }
    else if (!isQuiet(f0, true)) {
      await sleep(2500) // a check that needs no person passes by itself in a moment
      const f = await waitingCheck()
      if (f && !live()) await startCheck(f)
    }
  }
  // A hand-off that started during this action (just now, or by the watcher meanwhile): say so, once.
  const h = handoff()
  if (live() && !h.notified) { h.notified = true; notes.push(noticeFor(h)) }
  return notes.join('\n')
}

// A known check's frame can load a moment after the page around it (12-01: Auth0's
// login page showed its captcha wrapper first; reCAPTCHA came seconds later and was
// handed over box-only, after the agent had been told to hand over the whole browser):
// the page is looked at again before it is called a lookalike.
const LOOKAGAIN_MS = [2000, 2000]
async function lookalike() {
  const f = await withTimeout(scanChecks(), 8000).catch(() => null)
  if (!f || f.known || hinted.has(pageKey(f.url))) return ''
  const sus = await withTimeout(suspectCheck(), 5000).catch(() => null)
  if (!sus) return ''
  for (const ms of LOOKAGAIN_MS) {
    await sleep(ms)
    if (live()) return '' // the watcher handed a check over meanwhile; its notice follows
    const g = await withTimeout(scanChecks(), 8000).catch(() => null)
    if (!g || g.known || pageKey(g.url) !== pageKey(f.url)) return '' // a known check after all, or the page moved on
  }
  const still = await withTimeout(suspectCheck(), 5000).catch(() => null)
  if (!still) return ''
  hinted.add(pageKey(f.url))
  const looks = [still.el && `an element "${still.el}"`, still.text && `the words "${still.text}"`].filter(Boolean).join(' and ')
  record({ kind: 'unrecognized', host: f.host, url: f.url, looks })
  return `POSSIBLE HUMAN CHECK: ${f.host || 'this page'} shows ${looks}, which looks like a human check (a slider, a text CAPTCHA or a provider this browser does not know), so it cannot be handed to your owner box-only. If it blocks you, do not try it yourself: call browser_handoff to give your owner the whole browser for it. If it is not a check, carry on.`
}

// In between actions, while the agent is using the browser (last 2 min).
export function startWatcher() {
  let busy = false; let since = 0
  setInterval(async () => {
    if (busy || live() || Date.now() - lastActivity > 120000) { since = 0; return }
    busy = true
    try {
      const f = await withTimeout(scanChecks(), 8000)
      if (!waits(f) || isQuiet(f, false)) since = 0
      else if (!since) since = Date.now()
      else if (Date.now() - since >= 2500) { since = 0; await startCheck(f) }
    } catch { since = 0 } finally { busy = false }
  }, 1500).unref()
}
