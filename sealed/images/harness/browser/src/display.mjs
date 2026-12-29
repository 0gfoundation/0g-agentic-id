// The screen: a TigerVNC X server the browser shows up on, listening on
// loopback only. The image ships Xtigervnc; PROTOTYPE builds can bring an
// unpacked bundle instead (VNC_BUNDLE). Without either the owner's page falls
// back to polled screenshots.
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { join } from 'node:path'
import { DISPLAY_NUM, NO_VNC, SCREEN, STATE_DIR, VNC_BUNDLE, VNC_PORT, XVNC, log, sleep } from './config.mjs'

const portOpen = (port) => new Promise((res) => { const s = net.connect(port, '127.0.0.1'); s.on('connect', () => { s.destroy(); res(true) }); s.on('error', () => res(false)) })

// The Xvnc binary and its environment: the image's, or the bundle's (whose
// compiled-in xkbcomp path is patched to /tmp/xkb).
function locate() {
  if (existsSync(XVNC)) return { bin: XVNC, env: process.env }
  if (!VNC_BUNDLE || !existsSync(VNC_BUNDLE)) return null
  const dir = join(STATE_DIR, 'vnc')
  const bin = join(dir, 'usr/bin/Xtigervnc')
  if (!existsSync(bin)) { mkdirSync(dir, { recursive: true, mode: 0o700 }); execFileSync('tar', ['xzf', VNC_BUNDLE, '-C', dir]) }
  const libs = join(dir, 'usr/lib/x86_64-linux-gnu')
  mkdirSync('/tmp/xkb', { recursive: true })
  writeFileSync('/tmp/xkb/xkbcomp', `#!/bin/sh\nLD_LIBRARY_PATH=${libs} exec ${join(dir, 'usr/bin/xkbcomp')} "$@"\n`, { mode: 0o755 })
  return { bin, env: { ...process.env, LD_LIBRARY_PATH: libs } }
}

let xvnc = null
export const stopDisplay = () => { try { xvnc?.kill() } catch {} }

const isXvnc = (pid) => { try { return /Xtigervnc|Xvnc/.test(readFileSync(`/proc/${pid}/cmdline`, 'latin1').split('\0')[0]) } catch { return false } }

export async function clearDisplay(display, { isServer = isXvnc, tmp = '/tmp' } = {}) {
  const lock = join(tmp, `.X${display}-lock`)
  let pid = 0
  try { pid = Number(readFileSync(lock, 'utf8').trim()) || 0 } catch {}
  if (pid && isServer(pid)) {
    try { process.kill(pid) } catch {}
    for (let i = 0; i < 40 && isServer(pid); i++) await sleep(25)
  }
  try { rmSync(lock, { force: true }) } catch {}
}

// -> true when the display is up (DISPLAY=:N for the browser), false for screenshots.
export async function startDisplay() {
  if (NO_VNC) return false
  try {
    const x = locate()
    if (!x) { log('no Xtigervnc: screenshot live view'); return false }
    try { mkdirSync('/tmp/.X11-unix', { mode: 0o1777 }) } catch {}
    await clearDisplay(DISPLAY_NUM)
    // No clipboard either way and no resizing from a viewer: the owner gets pixels and input only.
    xvnc = spawn(x.bin, [`:${DISPLAY_NUM}`, '-rfbport', String(VNC_PORT), '-localhost', '-SecurityTypes', 'None', '-geometry', `${SCREEN.w}x${SCREEN.h}`, '-depth', '24', '-AlwaysShared',
      '-AcceptCutText=0', '-SendCutText=0', '-SendPrimary=0', '-AcceptSetDesktopSize=0'], { env: x.env, stdio: ['ignore', 'ignore', 'pipe'] })
    let errText = ''; xvnc.stderr.on('data', (d) => { errText = (errText + d).slice(-2000) })
    xvnc.on('error', (err) => { log(`Xvnc cannot start: ${err.message}`); xvnc = null })
    xvnc.on('exit', (code) => { log(`Xvnc exited (${code}): ${errText.split('\n').filter((l) => /error|fatal|fail/i.test(l)).slice(-3).join(' | ')}`); xvnc = null })
    for (let i = 0; i < 200; i++) { if (await portOpen(VNC_PORT)) return true; if (!xvnc) return false; await sleep(25) }
    log('Xvnc did not open its port: screenshot live view'); return false
  } catch (err) { log(`VNC unavailable (${err.message}): screenshot live view`); return false }
}
