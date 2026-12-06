// Who this agent is on AgentDNA, for the owner's page: its name, avatar and
// number from its on-chain agent card. The agent ID comes from the runtime
// snapshot (the agent doc, where the harness writes one as a file) or from the
// serve proof sealed signs on /hello; the network is the AgentDNA deployment
// whose contract holds this agent's own agentSeal under that ID (IDs repeat
// across networks); the card is what the contract's tokenURI points at.
// Fetched with curl so the sandbox's egress proxy applies. Missing pieces stay
// empty, and the page shows the AgentDNA mark instead of an avatar.
// PRODUCT: sealed should pass the agent ID, contract and RPC to the agent as public facts.
import { execFile } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { AGENT_DOC, AGENT_PUBLIC_URL, AGENT_SEAL, log } from './config.mjs'

export const DEPLOYMENTS = [ // each network's attestor /config (contracts/DEPLOYMENT.md §6)
  { net: 'mainnet', chainId: 16661, rpc: 'https://evmrpc.0g.ai', contract: '0x92f66386092883f738032c472424255362a2cc6d' },
  { net: 'testnet', chainId: 16602, rpc: 'https://evmrpc-testnet.0g.ai', contract: '0x34493302287308f565cf3409daadedf4c8895648' },
  { net: 'dev', chainId: 16602, rpc: 'https://evmrpc-testnet.0g.ai', contract: '0x5bb50987521a3fb7da6cd6acc0ad1061d975b24a' },
]
const SEL = { getAgentSeal: '0x76381ef1', tokenURI: '0xc87b56dd' }

const ID = { seal: AGENT_SEAL, rev: 0 }
// rev counts the times the card was read: an open standby page reloads to show it.
export const agentInfo = () => ({ id: ID.agentId || '', name: ID.name || '', seal: ID.seal || '', image: ID.image || '', tee: !!ID.tee, chainId: ID.chainId || null, rev: ID.rev })

const curl = (args) => new Promise((res) => execFile('curl', ['-fsS', '--max-time', '10', ...args], { maxBuffer: 4 << 20 }, (err, out) => res(err ? null : out)))
const u256 = (n) => BigInt(n).toString(16).padStart(64, '0')
async function ethCall(rpc, to, data) {
  const r = await curl(['-H', 'content-type: application/json', '--data', JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] }), rpc])
  try { const x = JSON.parse(r).result; return typeof x === 'string' ? x : null } catch { return null }
}
// "| label | `value` |" rows of the agent doc's runtime snapshot.
export function snapshotRow(doc, label) {
  return (doc.match(new RegExp('\\|\\s*' + label.replace(/[()]/g, '\\$&') + '\\s*\\|\\s*`([^`]+)`')) || [])[1] || ''
}
// The agent ID in a serve proof: X-Agent-Proof is "0x<signature>.<base64url JSON>".
export function agentIdFromProofHeader(headers) {
  const m = String(headers || '').match(/^x-agent-proof:\s*0x[0-9a-f]+\.([A-Za-z0-9_-]+)/im)
  if (!m) return ''
  try { const p = JSON.parse(Buffer.from(m[1], 'base64url').toString()); return /^\d+$/.test(String(p.agent_id)) ? String(p.agent_id) : '' } catch { return '' }
}
// The string an eth_call returned for a `string` result.
export function abiString(hex) {
  if (!hex || hex.length < 130) return ''
  const b = Buffer.from(hex.slice(2), 'hex')
  return b.subarray(64, 64 + Number(b.readBigUInt64BE(56))).toString('utf8')
}

async function agentIdFromProof() {
  for (const t of [['--noproxy', '*', 'http://127.0.0.1:8080/hello'], ...(AGENT_PUBLIC_URL ? [[AGENT_PUBLIC_URL + '/hello']] : [])]) {
    const id = agentIdFromProofHeader(await curl(['-D', '-', '-o', '/dev/null', ...t]))
    if (id) return id
  }
  return ''
}

// -> true when the card was read.
export async function loadIdentity() {
  let doc = ''
  try { doc = readFileSync(AGENT_DOC, 'utf8') } catch {}
  ID.seal = ID.seal || snapshotRow(doc, 'agent seal')
  ID.agentId = snapshotRow(doc, 'agent ID (on-chain)')
  let dep = null
  if (/^\d+$/.test(ID.agentId) && snapshotRow(doc, 'chain RPC') && /^0x[0-9a-fA-F]{40}$/.test(snapshotRow(doc, 'contract'))) {
    dep = { rpc: snapshotRow(doc, 'chain RPC'), contract: snapshotRow(doc, 'contract'), net: '', chainId: null }
  } else {
    ID.agentId = ID.agentId || await agentIdFromProof()
    if (!/^\d+$/.test(ID.agentId) || !/^0x[0-9a-fA-F]{40}$/.test(ID.seal)) { log(`identity: no agent ID or agentSeal (id "${ID.agentId}")`); return false }
    const seals = await Promise.all(DEPLOYMENTS.map((d) => ethCall(d.rpc, d.contract, SEL.getAgentSeal + u256(ID.agentId))))
    dep = DEPLOYMENTS.find((d, i) => seals[i] && seals[i].length >= 66 && '0x' + seals[i].slice(-40).toLowerCase() === ID.seal.toLowerCase()) || null
  }
  if (!dep) { log(`identity: agent #${ID.agentId} not found on a known AgentDNA network`); return false }
  const uri = abiString(await ethCall(dep.rpc, dep.contract, SEL.tokenURI + u256(ID.agentId)))
  let card = null
  if (uri.startsWith('data:application/json')) { const m = uri.match(/^data:([^,]*),([\s\S]*)$/); if (m) card = JSON.parse(/;base64/.test(m[1]) ? Buffer.from(m[2], 'base64').toString() : decodeURIComponent(m[2])) }
  else if (/^https:\/\//.test(uri)) { const j = await curl([uri]); if (j) card = JSON.parse(j) }
  if (!card) { log(`identity: agent #${ID.agentId} has no readable card`); return false }
  const img = typeof card.image === 'string' && card.image.length < 200000 && /^(data:image\/|https:\/\/)/.test(card.image) ? card.image : ''
  Object.assign(ID, { name: String(card.name || '').slice(0, 80), image: img, tee: Array.isArray(card.trustModels) && card.trustModels.includes('tee-attestation'), chainId: card.registrations?.[0]?.chainId || dep.chainId || null })
  ID.rev++
  log(`identity: agent #${ID.agentId} "${ID.name}"${dep.net ? ' on ' + dep.net : ''}`)
  return true
}

// Each read is a few calls through the sandbox's egress proxy and the chain's public RPC, and
// one of them can fail at boot (12-06: agent #663's page showed no name or avatar while its
// card was readable). Read again until it works: after 15 s, 30 s, 1 and 2 min, then every 5 min
// for an hour.
export const identityRetryDelay = (attempt) => (attempt < 4 ? [15, 30, 60, 120][attempt] : 300) * 1000
export async function keepLoadingIdentity(load = loadIdentity, sleepFor = (ms) => new Promise((r) => setTimeout(r, ms))) {
  for (let attempt = 0; attempt < 16; attempt++) {
    if (await load().catch((err) => { log(`identity: ${err.message}`); return false })) return true
    await sleepFor(identityRetryDelay(attempt))
  }
  return false
}
