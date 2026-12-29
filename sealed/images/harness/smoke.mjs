import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const LIMIT_MS = 60_000
const root = process.argv[2]
const model = createServer((_, res) => res.end('{}'))
await new Promise((r) => model.listen(0, '127.0.0.1', r))
const taken = createServer()
await new Promise((r) => taken.listen(0, '127.0.0.1', r))
const { port } = taken.address()
await new Promise((r) => taken.close(r))
const dir = mkdtempSync(join(tmpdir(), 'smoke-'))
for (const d of ['dsh', 'home', 'conversation']) mkdirSync(join(dir, d))

const from = performance.now()
const harness = spawn(process.execPath, [join(root, 'bin/0g-harness.mjs')], {
  cwd: join(dir, 'dsh'),
  env: {
    PATH: process.env.PATH,
    HOME: join(dir, 'home'),
    DSH_HOME: join(dir, 'dsh'),
    SEAL_BRIDGE_TOKEN: 'smoke',
    SEAL_BRIDGE_PORT: String(port),
    SEAL_MODEL_PROVIDER: 'smoke',
    SEAL_MODEL_ID: 'smoke-1',
    SEAL_MODEL_BASE_URL: `http://127.0.0.1:${model.address().port}`,
    SEAL_MODEL_API: 'openai-completions',
    SEAL_MODEL_API_KEY: 'smoke',
    SEAL_CONVERSATION_FILE: join(dir, 'conversation/owner-chat.session.jsonl'),
    SEAL_SIGN_SOCK: join(dir, 'none.sock'),
    ...(process.env.COMPILE_INTO ? { NODE_COMPILE_CACHE: process.env.COMPILE_INTO } : {}),
  },
  stdio: ['ignore', 'pipe', 'pipe'],
})
let log = ''
harness.stdout.on('data', (d) => { log += d })
harness.stderr.on('data', (d) => { log += d })
const exited = new Promise((r) => harness.once('exit', r))

let ready = false
while (!ready && harness.exitCode === null && performance.now() - from < LIMIT_MS) {
  ready = await fetch(`http://127.0.0.1:${port}/readyz`).then((r) => r.status === 200, () => false)
  if (!ready) await new Promise((r) => setTimeout(r, 25))
}
const took = Math.round(performance.now() - from)
harness.kill('SIGTERM')
const ended = await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 15_000))])
harness.kill('SIGKILL')
rmSync(dir, { recursive: true, force: true })
if (!ready || !ended) {
  console.error(`the harness in ${root} ${ready ? 'did not end by itself' : `did not take messages within ${took} ms`}:\n${log}`)
  process.exit(1)
}
console.log(`the harness in ${root} takes messages after ${took} ms`)
process.exit(0)
