// The page's routes on sealed's service list: node --test test/services.test.mjs
import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// A sign socket that keeps one list, as sealed's POST /services does: the
// list it is given replaces the one before.
const dir = mkdtempSync(join(tmpdir(), 'browser-services-'))
const sock = join(dir, 'sign.sock')
let list = []
let posts = 0
const server = http.createServer((req, res) => {
  let s = ''
  req.on('data', (d) => { s += d })
  req.on('end', () => {
    if (req.method === 'POST') { posts++; list = JSON.parse(s).services }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ services: list }))
  })
})
await new Promise((r) => server.listen(sock, r))
process.env.SEAL_SIGN_SOCK = sock
const { registerServices } = await import('../src/services.mjs')

test('the page routes are put back when the agent\'s own registration leaves them out', async () => {
  try {
    list = [{ path: '/api/shop', method: 'GET', backend: 'http://127.0.0.1:9000' }]
    assert.equal(await registerServices(4321, true), true)
    const ours = (l) => l.filter((e) => e.path.startsWith('/api/browser-live')).map((e) => e.path).sort()
    assert.deepEqual(ours(list), ['/api/browser-live', '/api/browser-live/events', '/api/browser-live/frame', '/api/browser-live/input', '/api/browser-live/state', '/api/browser-live/ws'])
    assert.ok(list.some((e) => e.path === '/api/shop'))
    // Nothing missing: nothing is sent.
    const before = posts
    assert.equal(await registerServices(4321, true), true)
    assert.equal(posts, before)
    // The agent registers its own list alone (seal_register_service).
    list = [{ path: '/api/report', method: 'POST', backend: 'http://127.0.0.1:9001' }]
    assert.equal(await registerServices(4321, true), true)
    assert.equal(ours(list).length, 6)
    assert.ok(list.some((e) => e.path === '/api/report'))
  } finally {
    server.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
