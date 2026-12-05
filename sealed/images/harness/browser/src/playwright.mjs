// The image's Playwright MCP server on the image's Chromium, behind sealed's
// credential proxy: a [[credential:<name>]] placeholder typed into a page is
// filled for the hosts and positions the owner allowed. The proxy's address and
// per-boot password come from HTTPS_PROXY (DSH passes it to stdio servers);
// Chromium trusts the proxy's per-boot CA by the fingerprint of its public key
// (--ignore-certificate-errors-spki-list), on top of the system roots; no other
// certificate error is ignored. Chromium's own process sandbox needs user
// namespaces the container does not grant, so it runs without it.
//
// Chromium also opens its DevTools port on loopback for this server (screens,
// checks, saved logins), and shows on the VNC display when there is one.
import { spawn } from 'node:child_process'
import { X509Certificate, createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { CDP_PORT, CHROMIUM, CREDENTIAL_CA, DISPLAY_NUM, HEADED, OUTPUT_DIR, PLAYWRIGHT_MCP, SCREEN, log } from './config.mjs'
import { STATE_FILE } from './sessions.mjs'

export function startPlaywright({ vnc, extraArgs = [] }) {
  // AcceptCHFrame off: a site that sends an ACCEPT_CH frame at connect (Google:
  // google.com, accounts.google.com) makes Chromium restart the request with the
  // client hints, and behind the authenticated proxy that restart never completes,
  // so the page never loads. Without it the hints come with the next request.
  const args = ['--disable-dev-shm-usage', '--disable-features=AcceptCHFrame', `--remote-debugging-port=${CDP_PORT}`, '--remote-debugging-address=127.0.0.1']
  // On the owner's screen, one wheel step is one frame: smooth scrolling animates
  // each step over ~250 ms in 6-8 frames, which a far-away owner gets late and queued.
  if (vnc) args.push('--window-position=0,0', `--window-size=${SCREEN.w},${SCREEN.h}`, '--disable-smooth-scrolling')
  const launchOptions = { executablePath: CHROMIUM, headless: !vnc && !HEADED, chromiumSandbox: false, args }
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy
  if (proxy) {
    const u = new URL(proxy)
    launchOptions.proxy = { server: `${u.protocol}//${u.host}`, username: decodeURIComponent(u.username), password: decodeURIComponent(u.password), bypass: process.env.NO_PROXY || process.env.no_proxy || '' }
    try {
      const spki = new X509Certificate(readFileSync(CREDENTIAL_CA)).publicKey.export({ type: 'spki', format: 'der' })
      args.push('--ignore-certificate-errors-spki-list=' + createHash('sha256').update(spki).digest('base64'))
    } catch (err) {
      // No credential CA this boot: hosts the proxy terminates fail TLS; the rest are tunnelled and work.
      log(`no credential CA (${CREDENTIAL_CA}: ${err.message}); hosts the credential proxy fills fail TLS`)
    }
  }
  // The configuration holds the proxy password: a 0700 directory, removed at exit.
  const dir = mkdtempSync(join(tmpdir(), 'browser-live-'))
  const config = join(dir, 'config.json')
  writeFileSync(config, JSON.stringify({
    browser: { browserName: 'chromium', isolated: true, launchOptions, ...(vnc ? { contextOptions: { viewport: null } } : {}) },
    outputDir: OUTPUT_DIR,
  }), { mode: 0o600 })
  const child = spawn(PLAYWRIGHT_MCP, ['--config', config, '--storage-state', STATE_FILE, ...extraArgs],
    { stdio: ['pipe', 'pipe', 'inherit'], env: vnc ? { ...process.env, DISPLAY: `:${DISPLAY_NUM}` } : process.env })
  child.cleanup = () => { try { rmSync(dir, { recursive: true, force: true }) } catch {} }
  return child
}
