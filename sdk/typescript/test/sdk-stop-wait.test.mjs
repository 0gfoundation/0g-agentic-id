import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sdk-stop-wait-xdg';

const { AgentDNA } = await import('../dist/index.js');

const KEY = `0x${'11'.repeat(32)}`;
const OWNER = privateKeyToAccount(KEY).address;
const SEAL = `0x${'5e'.repeat(32)}`;
const SIG = `0x${'ab'.repeat(65)}`;
const PROVIDER = '0x' + '77'.repeat(20);
const BROKER = {
  app_id: 'broker-app',
  url: 'https://broker.example',
  signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
};
const REFUSED = 'the sandbox broker is not available right now; try again';
const at = (sec) => new Date(Date.parse('2026-12-24T10:00:00Z') + sec * 1000).toISOString();

const runningRow = (way, errorAt) => ({
  seal_id: SEAL, phase: 'running', sandbox_id: 'sb-1', sandbox_way: way,
  ...(errorAt ? { last_provision_error: `stop refused: ${REFUSED}`, last_provision_error_at: errorAt } : {}),
});
const rowOf = (r) => (r && r.unreadable ? null : r);
const last = (arr) => arr[arr.length - 1];

/** An attestor double whose GET /deployment/:seal answers walk `reads`
 * (unreadable entries fail with 500); every request is logged. */
async function stopAttestor({ config = {}, reads = [], onStops } = {}) {
  const log = [];
  const signed = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : null;
      log.push({ method: req.method, path: url.pathname, body: JSON.stringify(body) });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_provider_addr: PROVIDER, sandbox_snapshot: '0g-sealed', sandbox_grantee: 'grant', ...config });
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        const r = rowOf(reads[0]);
        if (reads.length > 1) reads.shift();
        if (!r) return json(500, { error: 'no row' });
        return json(200, r);
      }
      if (req.method === 'POST' && url.pathname === '/stop') {
        onStops?.();
        return json(202, { ok: true });
      }
      json(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ag = new AgentDNA({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + 'cc'.repeat(20) },
    chain: { id: 16602 },
    account: { address: OWNER },
    walletClient: { signMessage: async ({ message }) => { signed.push(message); return SIG; } },
  });
  return {
    ag, log, signed,
    gets: () => log.filter((r) => r.method === 'GET' && r.path === `/deployment/${SEAL}`).length,
    stops: () => log.filter((r) => r.method === 'POST' && r.path === '/stop').length,
    close: () => new Promise((r) => server.close(r)),
  };
}

test('stop without wait asks only: one POST, no row read before or after', async () => {
  const att = await stopAttestor();
  try {
    await att.ag.agent.stop(SEAL, 'sb-1');
    assert.equal(att.stops(), 1);
    assert.equal(att.gets(), 0, 'no public row read at all');
    assert.equal(att.signed.length, 1, 'the envelope was signed');
  } finally { await att.close(); }
});

test('stop with wait is done when the row says any phase but running (two readings)', async () => {
  const att = await stopAttestor({ reads: [runningRow('deposit'), runningRow('deposit'), { phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'deposit', last_provision_error: 'old', last_provision_error_at: at(-100) }] });
  try {
    const r = await att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 });
    assert.equal(r.phase, 'stopped');
    assert.equal(att.stops(), 1);
    assert.ok(att.gets() >= 3, 'the row was read before and then polled to the new phase');
  } finally { await att.close(); }
});

test('a refused stop surfaces StopRefusedError, exported from the index and browser', async () => {
  const { StopRefusedError } = await import('../dist/index.js');
  const { StopRefusedError: fromBrowser } = await import('../dist/browser.js');
  assert.equal(typeof StopRefusedError, 'function');
  assert.equal(typeof fromBrowser, 'function');
  const att = await stopAttestor({
    reads: [runningRow('deposit'), runningRow('deposit', at(30))],
  });
  try {
    await assert.rejects(
      att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 }),
      (e) => e instanceof StopRefusedError && e.reason === REFUSED && /stop refused/.test(e.message),
    );
    assert.equal(att.stops(), 1, 'the stop was taken on before the refusal was read');
  } finally { await att.close(); }
});

test('an old refusal that already sat in the row before does not count', async () => {
  const att = await stopAttestor({
    reads: [runningRow('deposit', at(0)), runningRow('deposit', at(0)), { phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'deposit' }],
  });
  try {
    const r = await att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 });
    assert.equal(r.phase, 'stopped');
  } finally { await att.close(); }
});

test('a second refusal with the same words and a new time counts', async () => {
  const { StopRefusedError } = await import('../dist/index.js');
  const att = await stopAttestor({
    reads: [runningRow('deposit', at(0)), runningRow('deposit', at(60))],
  });
  try {
    await assert.rejects(
      att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 }),
      (e) => e instanceof StopRefusedError && e.reason === REFUSED,
    );
  } finally { await att.close(); }
});

test('the time up: an error that says it has not stopped yet and still runs', async () => {
  const att = await stopAttestor({ reads: [runningRow('deposit')] });
  try {
    await assert.rejects(
      att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 3, timeoutMs: 30 }),
      (e) => /has not stopped yet/.test(e.message) && /still runs/.test(e.message),
    );
  } finally { await att.close(); }
});

test('a row that cannot be read, before or between reads, keeps neither the stop nor the wait away', async () => {
  const att = await stopAttestor({
    reads: [
      { unreadable: true },
      { unreadable: true },
      { phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'deposit' },
    ],
  });
  try {
    const r = await att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 });
    assert.equal(r.phase, 'stopped');
    assert.equal(att.stops(), 1, 'the unreadable row did not keep the stop from being sent');
  } finally { await att.close(); }
});

test('an aborted wait ends the wait, not the stop', async () => {
  const { StopWaitCancelledError } = await import('../dist/AgenticID.js');
  let stopped = false;
  const ac = new AbortController();
  const att = await stopAttestor({
    reads: [runningRow('deposit'), runningRow('deposit')],
    onStops: () => { stopped = true; setTimeout(() => ac.abort(), 2); },
  });
  try {
    await assert.rejects(
      att.ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000, signal: ac.signal }),
      (e) => e instanceof StopWaitCancelledError,
    );
    assert.equal(stopped, true, 'the stop request itself was taken on');
    assert.equal(att.stops(), 1);
  } finally { await att.close(); }
});

test('the wait works the same for a sandbox the 0G account pays for', async () => {
  const att = await stopAttestor({
    config: { sandbox_broker: BROKER },
    reads: [
      runningRow('account', at(-50)),
      runningRow('account', at(-50)),
      { phase: 'stopped', sandbox_id: 'sb-1', sandbox_way: 'account', last_provision_error: 'old stop refused: x', last_provision_error_at: at(-50) },
    ],
  });
  try {
    const r = await att.ag.agent.stop(SEAL, 'sb-1', { payFrom: '0g-account', wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 });
    assert.equal(r.phase, 'stopped');
    const envelope = JSON.parse(att.signed[att.signed.length - 1]);
    assert.equal(getAddress(envelope.provider), getAddress(BROKER.signer), 'the envelope names the broker, as the account way signs');
  } finally { await att.close(); }
});

test('a refused stop on the account way surfaces the reason too', async () => {
  const { StopRefusedError } = await import('../dist/index.js');
  const att = await stopAttestor({
    config: { sandbox_broker: BROKER },
    reads: [runningRow('account', at(10)), runningRow('account', at(10)), runningRow('account', at(70))],
  });
  try {
    await assert.rejects(
      att.ag.agent.stop(SEAL, 'sb-1', { payFrom: '0g-account', wait: 'stopped', pollIntervalMs: 4, timeoutMs: 2000 }),
      (e) => e instanceof StopRefusedError && e.reason === REFUSED,
    );
  } finally { await att.close(); }
});
