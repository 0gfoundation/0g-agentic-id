// Web logins: a credential with sites and no value, whose login the agent's
// browser saves; `cred set … site=` defines one, `cred connect` hands the
// agent's browser to the owner to log in.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { keccak256 } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { CredentialsApi, credentialSetTypes, CREDENTIALS_DOMAIN_NAME, CREDENTIALS_DOMAIN_VERSION, definitionOf, webLoginSite } from '../dist/index.js';
import { answerPending, credOp, renderCredentials, renderPending } from '../dist/cli/credentials.js';

const SEAL_PUB = '0x024e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e';
const SEAL_ID = '0x0fb3604de692a0a2ceae1d9e655d0dc28a8a81340534df4ba5c9a66a375f7c8f';
const CHAIN_ID = 16602;
const CONTRACT = '0x5BB5000000000000000000000000000000000001';
const owner = privateKeyToAccount('0x' + '11'.repeat(32));

// The exact bytes sealed's TestWebLoginDefinitionFromTheSDK opens.
const SUPABASE_DEF = '{"v":1,"name":"supabase","hosts":[],"positions":[],"use":"browser","value_hash":"","description":"Web login: supabase.com","writeback":true,"browser":{"sites":["supabase.com"]}}';

test('definitionOf: a web login carries its sites only, in fixed key order', () => {
  const d = definitionOf({ name: 'supabase', hosts: ['ignored.example'], positions: [], browser: { sites: ['supabase.com'] }, description: 'Web login: supabase.com', allowReveal: true }, '0xabc');
  assert.equal(JSON.stringify(d), SUPABASE_DEF);
});

test('webLoginSite: domain names only', () => {
  assert.equal(webLoginSite(' Supabase.COM. '), 'supabase.com');
  for (const bad of ['localhost', '10.0.0.1', '*.a.com', 'a.com:443', 'https://a.com', 'a..com', '-a.com', '']) assert.equal(webLoginSite(bad), undefined, bad);
});

async function signed(doc) {
  doc.signature = await owner.signTypedData({
    domain: { name: CREDENTIALS_DOMAIN_NAME, version: CREDENTIALS_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT },
    types: credentialSetTypes, primaryType: 'CredentialSet',
    message: { sealId: doc.set.seal_id, ownerEpoch: BigInt(doc.set.owner_epoch), version: BigInt(doc.set.version), entries: doc.set.entries.map((e) => ({ name: e.name, defHash: e.def_hash })) },
  });
  return doc;
}

// An attestor holding a set with one web login (no value), taking writes.
async function attestor() {
  const defB = Buffer.from(SUPABASE_DEF);
  const stored = { version: 3, owner_epoch: 5, writebacks: {}, document: await signed({
    set: { seal_id: SEAL_ID, owner_epoch: 5, version: 3, entries: [{ name: 'supabase', def_hash: keccak256(defB) }] },
    signature: '0x', defs: { supabase: defB.toString('base64') }, values: {} }) };
  const posted = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/credentials') return json(200, stored);
      if (req.method === 'POST' && url.pathname === '/credentials') { posted.push(JSON.parse(Buffer.concat(chunks).toString())); return json(200, { ok: true, version: 4 }); }
      if (req.method === 'GET' && url.pathname.startsWith('/deployment/')) return json(200, { phase: 'stopped' });
      json(404, {});
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ctx = { attestorUrl: `http://127.0.0.1:${server.address().port}`, chain: { id: CHAIN_ID }, addresses: { agenticID: CONTRACT }, account: owner,
    walletClient: { signMessage: ({ message }) => owner.signMessage({ message }), signTypedData: (a) => owner.signTypedData(a) } };
  return { server, posted, api: new CredentialsApi(ctx, { agentSealPubkey: async () => SEAL_PUB }) };
}

test('a stored web login reads back verified, and is written with no value', async () => {
  const a = await attestor();
  try {
    const cur = await a.api.get(SEAL_ID);
    assert.deepEqual(cur.definitions[0].browser, { sites: ['supabase.com'] });
    for (const [bad, why] of [
      [{ sites: ['Neon.tech'] }, /lower-case domain names/],
      [{ sites: [] }, /1 to 8 sites/],
      [{ sites: ['a.com', 'a.com'] }, /each once/],
    ]) {
      await assert.rejects(a.api.put(SEAL_ID, [{ name: 'neon', hosts: [], positions: [], browser: bad }], { baseVersion: 3 }), why);
    }
    await assert.rejects(a.api.put(SEAL_ID, [{ name: 'neon', hosts: [], positions: [], browser: { sites: ['neon.tech'] }, value: 'x' }], { baseVersion: 3 }), /takes no value/);
    await assert.rejects(a.api.setAllowReveal(SEAL_ID, 'supabase', true), /web login/);
    // Kept as it is next to a new entry, and a new one has no value either.
    const out = await a.api.put(SEAL_ID, [...cur.definitions.map((d) => ({ name: d.name, hosts: d.hosts, positions: d.positions, use: d.use, description: d.description, writeback: d.writeback, browser: d.browser })),
      { name: 'neon', hosts: [], positions: [], browser: { sites: ['neon.tech', 'console.neon.tech'] } }], { baseVersion: 3 });
    assert.equal(out.version, 4);
    const doc = a.posted[0].document;
    assert.deepEqual(doc.values, {});
    assert.equal(Buffer.from(doc.defs.supabase, 'base64').toString(), SUPABASE_DEF, 'an unchanged web login keeps its bytes (and so its saved login)');
    const neon = JSON.parse(Buffer.from(doc.defs.neon, 'base64').toString());
    assert.equal(neon.use, 'browser');
    assert.equal(neon.writeback, true);
    assert.equal(neon.value_hash, '');
  } finally {
    a.server.close();
  }
});

// A stub of what credOp calls, recording writes.
function cliAgent({ defs = [], loaded = () => ({ version: 1, entries: [] }), login } = {}) {
  const puts = [];
  return { puts, ag: { credentials: {
    get: async () => ({ version: 7, ownerEpoch: 0, document: null, definitions: defs }),
    put: async (_seal, entries, opts) => { puts.push({ entries, opts }); return { version: 8, applied: true }; },
    agentUrl: async () => 'https://agent.example',
    loaded: async () => loaded(),
    loginInBrowser: login ?? (async () => ({ standbyUrl: 'https://agent.example/api/browser-live?t=abc' })),
  } } };
}

const io = (lines, extra = {}) => ({ json: false, out: (l) => lines.push(l), secret: async () => { throw new Error('asked for a value'); }, ...extra });

test('cli: set <name> site= defines a web login without asking for a value', async () => {
  const lines = [];
  const a = cliAgent();
  await credOp(a.ag, SEAL_ID, ['set', 'supabase', 'site=Supabase.com,supabase.co'], io(lines));
  const e = a.puts[0].entries.at(-1);
  assert.deepEqual(e.browser, { sites: ['supabase.com', 'supabase.co'] });
  assert.equal(e.description, 'Web login: supabase.com, supabase.co');
  assert.match(lines[0], /^added the web login supabase for supabase\.com, supabase\.co$/);
  assert.ok(lines.some((l) => /browser_session_save supabase/.test(l)), lines.join('\n'));
  await assert.rejects(credOp(a.ag, SEAL_ID, ['set', 'x', 'site=localhost'], io([])), (err) => err.code === 'BAD_FLAG' && /domain names/.test(err.message));
  await assert.rejects(credOp(a.ag, SEAL_ID, ['set', 'x', 'site=a.com', 'host=a.com'], io([])), (err) => err.code === 'BAD_FLAG' && /site=, desc= and expires=/.test(err.message));
});

test('cli: connect site= hands the browser to the owner and waits for the save', async () => {
  const lines = [];
  let calls = 0;
  const a = cliAgent({ loaded: () => ({ version: 8, entries: [{ name: 'supabase', ...(++calls > 2 ? { logged_in_at: 1794220000, saved_by: 'owner' } : { status: 'awaiting_login' }) }] }) });
  await credOp(a.ag, SEAL_ID, ['connect', 'supabase', 'site=supabase.com'], io(lines, { wait: true, signal: new AbortController().signal }), 'https://agent.example');
  assert.deepEqual(a.puts[0].entries.at(-1).browser, { sites: ['supabase.com'] });
  assert.ok(lines.includes('  https://agent.example/api/browser-live?t=abc'), lines.join('\n'));
  assert.ok(lines.some((l) => /never your password/.test(l)), lines.join('\n'));
  assert.match(lines.at(-1), /^logged in: the agent's browser keeps its login to supabase\.com$/);
});

test('cli: connect on a defined web login reuses it; a hand-off that ends without a login says so', async () => {
  const lines = [];
  const def = JSON.parse(SUPABASE_DEF);
  let calls = 0;
  const a = cliAgent({ defs: [def], loaded: () => ({ version: 7, entries: [{ name: 'supabase', status: 'awaiting_login', ...(++calls > 1 ? { login_ended: 'declined' } : {}) }] }) });
  await credOp(a.ag, SEAL_ID, ['connect', 'supabase'], io(lines, { wait: true, signal: new AbortController().signal }), 'https://agent.example');
  assert.equal(a.puts.length, 0, 'an unchanged web login is not written again');
  assert.match(lines.at(-1), /^the hand-off ended without a login \(declined\)/);
});

test('cli: connect when the agent\'s browser does not answer', async () => {
  const a = cliAgent({ login: async () => { throw new Error('credentials.loginInBrowser: HTTP 503 {"code":"login_failed"}'); } });
  await assert.rejects(credOp(a.ag, SEAL_ID, ['connect', 'supabase', 'site=supabase.com'], io([]), 'https://agent.example'),
    (err) => /did not answer/.test(err.message) && /others\.mcpServers/.test(err.remedy));
});

test('cli: approve on the agent\'s request for a web login adds it', async () => {
  const lines = [];
  const a = cliAgent();
  a.ag.credentials.pending = async () => [{ auth_req_id: 'r1', op: 'add', name: 'e2b', status: 'pending', params: { site: 'e2b.dev' }, reason: 'keep my login' }];
  await credOp(a.ag, SEAL_ID, ['approve'], io(lines), 'https://agent.example');
  assert.deepEqual(a.puts[0].entries.at(-1).browser, { sites: ['e2b.dev'] });
  assert.match(lines[0], /^added the web login e2b for e2b\.dev$/);
});

// [c] on the agent's request for a web login: the owner logs in now (waited
// for), and the agent is told whether a login came of it, not before.
test('cli: [c] tells the agent it is logged in only once the owner\'s login is there', async () => {
  for (const [logs, want] of [[true, /and logged you in there\.$/], [false, /have not logged in to it yet/]]) {
    let calls = 0;
    const a = cliAgent({
      loaded: () => {
        calls++;
        const after = calls > 2 ? (logs ? { logged_in_at: 1794220000, saved_by: 'owner' } : { login_ended: 'declined' }) : {};
        return { version: 8, entries: [{ name: 'e2b', ...after }] };
      },
    });
    a.ag.credentials.pending = async () => [{ auth_req_id: 'r1', op: 'add', name: 'e2b', status: 'pending', params: { site: 'e2b.dev' }, reason: 'keep my login' }];
    const lines = [];
    const tell = await answerPending(a.ag, SEAL_ID, { ...io(lines, { local: null, signal: new AbortController().signal }), ask: async () => 'c' },
      { later: new Set(), tokenize: (l) => l.split(' '), agentUrl: 'https://agent.example' });
    assert.ok(lines.includes('  https://agent.example/api/browser-live?t=abc'), lines.join('\n'));
    assert.equal(tell.length, 1);
    assert.match(tell[0], want);
  }
});

test('cli: approve does not replace an entry of the name the agent asks to add', async () => {
  const a = cliAgent({ defs: [JSON.parse(SUPABASE_DEF)] });
  a.ag.credentials.pending = async () => [{ auth_req_id: 'r1', op: 'add', name: 'supabase', status: 'pending', params: { site: 'other.com' }, reason: 'mine' }];
  await assert.rejects(credOp(a.ag, SEAL_ID, ['approve'], io([]), 'https://agent.example'),
    (err) => /already exists \(a web login for supabase\.com\): approving would replace it/.test(err.message) && /deny r1/.test(err.remedy));
  assert.equal(a.puts.length, 0, 'nothing written');
});

test('pending: the agent\'s request for a web login is answered with approve', () => {
  const lines = renderPending([{ auth_req_id: '0x' + 'ab'.repeat(32), op: 'add', name: 'web-databricks', status: 'pending', params: { site: 'databricks.com' }, expires_at: 1900000000 }]);
  assert.ok(lines.some((l) => /^ {2}answer: .*cred .*approve 0xabababab {3}\(or deny\)$/.test(l)), lines.join('\n'));
  assert.ok(!lines.some((l) => /site=/.test(l) && /answer/.test(l)), 'no set … site= hint');
});

test('list: a web login shows its sites and who logged in', () => {
  const def = JSON.parse(SUPABASE_DEF);
  let lines = renderCredentials([def], 1, { supabase: { loggedInAt: 1794220000, savedBy: 'agent' } });
  assert.match(lines[0], /^supabase {2}→ {2}web login/);
  assert.ok(lines.some((l) => /sites {6}supabase\.com/.test(l)) && lines.some((l) => /saved by the agent/.test(l)), lines.join('\n'));
  assert.ok(!lines.some((l) => /\[\[credential:supabase\]\]/.test(l)), 'a web login has no placeholder');
  lines = renderCredentials([def], 1, { supabase: { awaiting: true, loginEnded: 'expired' } });
  assert.ok(lines.some((l) => /not yet .*connect supabase.*your last login there: expired/.test(l)), lines.join('\n'));
});
