// The owner's page is an agent service: sealed's :8080 proxy routes these paths
// to our loopback server (GET/POST /services on the sign socket; POST replaces
// the whole list, so other services are kept as they are).
import http from 'node:http'
import { ROUTE, SIGN_SOCK, log } from './config.mjs'

function signSock(method, path, body) {
  if (!SIGN_SOCK) return Promise.resolve(null)
  return new Promise((res, rej) => {
    const data = body ? JSON.stringify(body) : undefined
    const r = http.request({ socketPath: SIGN_SOCK, method, path, headers: data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {} }, (resp) => {
      let s = ''; resp.setEncoding('utf8'); resp.on('data', (d) => { s += d }); resp.on('end', () => {
        if (resp.statusCode >= 300) return rej(new Error(`sign socket ${method} ${path}: ${resp.statusCode} ${s.slice(0, 300)}`))
        try { res(JSON.parse(s)) } catch { res({}) }
      })
    })
    r.on('error', rej); if (data) r.write(data); r.end()
  })
}

let ours = false
// -> true when registered (false: no sign socket, the page is reachable only inside the sandbox).
// Checked on every use and while the link lasts (owner.mjs): the agent's own
// registration (seal_register_service) replaces the whole list and may leave
// these out, so they are put back when any is missing; the others are kept.
export async function registerServices(port, vnc) {
  const backend = `http://127.0.0.1:${port}`
  const mine = ourServices(backend, vnc)
  const cur = await signSock('GET', '/services')
  if (!cur) return false
  const listed = cur.services || []
  if (mine.every((m) => listed.some((e) => e.path === m.path && e.method === m.method && e.backend === m.backend))) { ours = true; return true }
  await signSock('POST', '/services', { services: [...listed.filter((e) => !e.path.startsWith(ROUTE)), ...mine] })
  ours = true
  return true
}
export function ourServices(backend, vnc) {
  return [
    { path: ROUTE, method: 'GET', description: 'The owner\'s page for this agent\'s browser (standby, human checks, hand-offs)', backend },
    { path: ROUTE + '/state', method: 'GET', description: 'Owner\'s page state', backend },
    { path: ROUTE + '/input', method: 'POST', description: 'Owner\'s page input', backend },
    { path: ROUTE + '/frame', method: 'GET', description: 'Owner\'s page screenshots', backend },
    { path: ROUTE + '/events', method: 'GET', description: 'Owner\'s page events', backend },
    ...(vnc ? [{ path: ROUTE + '/ws', method: 'GET', description: 'Owner\'s page live view', backend }] : []),
  ]
}
export async function unregisterServices() {
  if (!ours) return
  ours = false
  try {
    const cur = await signSock('GET', '/services')
    if (cur) await signSock('POST', '/services', { services: (cur.services || []).filter((e) => !e.path.startsWith(ROUTE)) })
  } catch (err) { log(`unregister: ${err.message}`) }
}
