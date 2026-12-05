// The MCP relay: newline-delimited JSON-RPC between the harness (our stdin and
// stdout) and Playwright MCP (the child). It adds our tools to Playwright's
// list and answers calls to them here; holds the agent's browser tools while
// the owner has the browser; and adds to each browser action's result what
// happened meanwhile (a check handed over, a hint).
function lines(stream, onLine) {
  let buf = ''
  stream.setEncoding('utf8')
  stream.on('data', (d) => {
    buf += d
    let i
    while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) onLine(l) }
  })
  return stream
}

// tools: { name: { description, inputSchema, run(args) -> text } }
// locked(): text when the agent's browser tools are held, else null
// afterAction(name): text to add to a browser action's result
// onResult(text): every Playwright tool result's text (the agent's calls and
// this server's own), before afterAction
// -> { callTool(name, args) }: this server's own call to a Playwright tool
// (to open the browser for the owner), answered here, never to the harness.
const textOf = (result) => (result?.content || []).map((c) => (c.type === 'text' ? c.text : '')).join('\n')
export function relay(child, { tools, locked, afterAction, onCall, onResult = async () => {} }) {
  const send = (obj) => process.stdout.write(JSON.stringify(obj) + '\n')
  const listIds = new Set()
  const calls = new Map() // id -> tool name, browser actions in flight
  const own = new Map() // our ids -> { res, rej }
  let ownSeq = 0
  lines(process.stdin, (line) => {
    let msg
    try { msg = JSON.parse(line) } catch { child.stdin.write(line + '\n'); return }
    if (msg.method === 'tools/list' && !msg.params?.cursor) listIds.add(msg.id)
    if (msg.method === 'tools/call') {
      onCall?.()
      const { name, arguments: a } = msg.params || {}
      if (typeof name === 'string' && Object.hasOwn(tools, name)) {
        // One that captures the browser's state waits out a hand-off as the
        // browser's own tools do (an owner's login is theirs until Done).
        const held = tools[name].lock ? locked() : null
        if (held) { send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: held }], isError: true } }); return }
        tools[name].run(a || {}).then(
          (text) => send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text }] } }),
          (err) => send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true } }))
        return
      }
      const held = locked()
      if (held) { send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: held }], isError: true } }); return }
      calls.set(msg.id, name)
    }
    child.stdin.write(line + '\n')
  }).on('end', () => child.stdin.end())
  lines(child.stdout, (line) => {
    let msg
    try { msg = JSON.parse(line) } catch { process.stdout.write(line + '\n'); return }
    if (msg.id !== undefined && listIds.has(msg.id) && Array.isArray(msg.result?.tools)) {
      listIds.delete(msg.id)
      for (const [name, t] of Object.entries(tools)) msg.result.tools.push({ name, description: t.description, inputSchema: t.inputSchema })
      return send(msg)
    }
    if (msg.id !== undefined && own.has(msg.id)) {
      const p = own.get(msg.id); own.delete(msg.id)
      if (msg.result) onResult(textOf(msg.result)).catch(() => {})
      return msg.error || msg.result?.isError ? p.rej(new Error(msg.error?.message || msg.result?.content?.[0]?.text || 'failed')) : p.res(msg.result)
    }
    if (msg.id !== undefined && calls.has(msg.id)) {
      const name = calls.get(msg.id); calls.delete(msg.id)
      if (!msg.result) return send(msg)
      onResult(textOf(msg.result)).catch(() => {}).then(() => afterAction(name)).then((extra) => { if (extra) msg.result.content = [...(msg.result.content || []), { type: 'text', text: extra }] }, () => {}).finally(() => send(msg))
      return
    }
    process.stdout.write(line + '\n')
  })
  return {
    callTool(name, args) {
      const id = `browser-live-${++ownSeq}`
      return new Promise((res, rej) => {
        own.set(id, { res, rej })
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) + '\n')
        setTimeout(() => { if (own.has(id)) { own.delete(id); rej(new Error(`${name} timed out`)) } }, 60000)
      })
    },
  }
}
