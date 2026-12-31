import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-refused-xdg';

const {
  AgentDNA, RequestRefusedError, StopRefusedError,
} = await import('../dist/index.js');
const fromBrowser = await import('../dist/browser.js');

const KEY = `0x${'11'.repeat(32)}`;
const OWNER = privateKeyToAccount(KEY).address;
const SEAL = `0x${'5e'.repeat(32)}`;
const SIG = `0x${'ab'.repeat(65)}`;
const T0 = Date.parse('2026-12-24T10:00:00Z');
const at = (s) => new Date(T0 + s * 1000).toISOString();
const RISEN = 'the price has risen above the highest you signed for';

async function harness({ config = {}, stageRows = [], listRows = [], onStop } = {}) {
  const log = [];
  const signed = [];
  let stageIdx = 0;
  let stopped = false;
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      let parsed = null;
      try { parsed = chunks.length ? JSON.parse(chunks.toString()) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, { sandbox_provider_addr: '0x' + '77'.repeat(20), sandbox_snapshot: '0g-sealed', ...config });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/deployments')) return json(200, listRows);
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        const r = stageRows[Math.min(stageIdx, stageRows.length - 1)];
        stageIdx += 1;
        if (r === null) return json(500, { error: 'no row' });
        return json(200, r);
      }
      if (req.method === 'GET' && url.pathname === '/deployments-owner' || url.pathname.startsWith('/deployments?')) return json(200, listRows);
      if (req.method === 'GET' && url.pathname === '/rpc') {
        const one = (r) => ({ jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` });
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'POST' && url.pathname === '/stop') {
        stopped = true;
        onStop?.();
        return json(202, { ok: true });
      }
      if (req.method === 'POST') return json(202, { ok: true, seal_id: SEAL, agent_seal_addr: OWNER, agent_id: 42 });
      json(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ag = new AgentDNA({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + 'cc'.repeat(20) },
    chain: { id: 16602 },
    account: { address: OWNER },
    walletClient: { signMessage: async ({ message }) => { signed.push(message); return SIG; }, account: { address: OWNER } },
  });
  return {
    ag, signed, log, isStopped: () => stopped,
    close: () => new Promise((r) => server.close(r)),
  };
}

const refusedRow = (phase, request, reason, errAt, stageAt) => ({
  seal_id: SEAL, agent_id: 42, phase, sandbox_id: 'sb-old', sandbox_way: 'deposit',
  framework: '0g-harness',
  agent_card: { name: 'st', url: 'https://8080-sb-old.proxy.example/hello' },
  container_stage: { state: phase === 'running' ? 'confirmed' : 'stopped', at: at(stageAt) },
  last_provision_error: `${request} refused: ${reason}`, last_provision_error_at: at(errAt),
});

test('RequestRefusedError is exported from the index and the browser; a stop refusal is one', async () => {
  assert.equal(typeof RequestRefusedError, 'function');
  assert.equal(typeof fromBrowser.RequestRefusedError, 'function');
  assert.ok(new StopRefusedError('x') instanceof RequestRefusedError);
  const e = new RequestRefusedError('reset', 'because');
  assert.equal(e.request, 'reset');
  assert.equal(e.reason, 'because');
  assert.match(e.message, /reset refused: because/);
});

test('a row carries lastRefused for any phase, fresh against the container stage', async () => {
  const list = [
    refusedRow('running', 'reset', RISEN, 30, 5),
    refusedRow('stopped', 'start', 'the 0G account has no money left', 30, 5),
    { ...refusedRow('running', 'reset', RISEN, 1, 40), sandbox_id: 'sb-2' },
  ];
  const h = await harness({ listRows: list });
  try {
    const rows = await h.ag.agent.listDeployments();
    assert.deepEqual(rows[0].lastRefused, { request: 'reset', reason: RISEN, at: at(30) });
    assert.deepEqual(rows[1].lastRefused, { request: 'start', reason: 'the 0G account has no money left', at: at(30) });
    assert.equal(rows[2].lastRefused, null, 'a refusal older than the container stage does not count');
    assert.equal(rows[0].lastProvisionError, null, 'lastProvisionError stays as it is: gated on phase failed');
  } finally { await h.close(); }
});

test('readStages holds last_provision_error and its time', async () => {
  const h = await harness({
    stageRows: [{ container_stage: { state: 'confirmed', at: at(5) }, last_provision_error: `reset refused: ${RISEN}`, last_provision_error_at: at(30) }],
  });
  try {
    const stages = await h.ag.agent.readStages(SEAL);
    assert.equal(stages.lastProvisionError, `reset refused: ${RISEN}`);
    assert.equal(stages.lastProvisionErrorAt, at(30));
  } finally { await h.close(); }
});

test('waitForRunning: a refused reset that changed nothing says so, not the old sandbox', async () => {
  const refusal = refusedRow('running', 'reset', RISEN, 30, 5);
  const h = await harness({
    stageRows: [
      { container_stage: { state: 'confirmed', at: at(5) } },
      refusal, refusal, refusal,
    ],
    listRows: [refusal],
  });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    await assert.rejects(
      h.ag.agent.waitForRunning(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 }),
      (e) => e instanceof RequestRefusedError && e.request === 'reset' && e.reason === RISEN,
    );
  } finally { await h.close(); }
});

test('waitForRunning: a refused start of a sandbox that was given back says what holds', async () => {
  const refusal = refusedRow('stopped', 'start', 'the 0G account has no money left', 70, 40);
  const h = await harness({
    stageRows: [
      { container_stage: { state: 'stopped', at: at(40), reason: 'stopped by the provider' } },
      refusal, refusal,
    ],
    listRows: [refusal],
  });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    await assert.rejects(
      h.ag.agent.waitForRunning(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 }),
      (e) => e instanceof RequestRefusedError && e.request === 'start',
    );
  } finally { await h.close(); }
});

test('waitForRunning: an old refusal does not count; the same words with a new time do', async () => {
  const rowRefused = (errAt) => refusedRow('running', 'reset', RISEN, errAt, 5);
  const running = {
    seal_id: SEAL, agent_id: 42, phase: 'running', sandbox_id: 'sb-new', sandbox_way: 'deposit',
    framework: '0g-harness',
    agent_card: { name: 'st', url: 'https://8080-sb-old.proxy.example/hello' },
    container_stage: { state: 'confirmed', at: at(60) },
  };
  const h = await harness({
    stageRows: [
      { sandbox_id: 'sb-old', container_stage: { state: 'confirmed', at: at(5) }, last_provision_error: `reset refused: ${RISEN}`, last_provision_error_at: at(30) },
      { sandbox_id: 'sb-new', container_stage: { state: 'confirmed', at: at(60) }, last_provision_error: `reset refused: ${RISEN}`, last_provision_error_at: at(30) },
    ],
    listRows: [running],
  });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    const r = await h.ag.agent.waitForRunning(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 });
    assert.equal(r.agentId, 42n);
    assert.match(r.url, /sb-old/);
  } finally { await h.close(); }
  const h2 = await harness({
    stageRows: [
      { container_stage: { state: 'confirmed', at: at(5) }, last_provision_error: `reset refused: ${RISEN}`, last_provision_error_at: at(30) },
      refusedRow('running', 'reset', RISEN, 90, 5),
      refusedRow('running', 'reset', RISEN, 90, 5),
    ],
    listRows: [refusedRow('running', 'reset', RISEN, 90, 5)],
  });
  try {
    const before = await h2.ag.agent.readStages(SEAL);
    await assert.rejects(
      h2.ag.agent.waitForRunning(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 }),
      (e) => e instanceof RequestRefusedError,
    );
  } finally { await h2.close(); }
});

test('waitForMint: a fresh refusal of a start or reset ends the wait with the attestor sentence', async () => {
  const h = await harness({
    stageRows: [
      { storage_stage: { state: 'confirmed', at: at(1) }, mint_stage: { state: 'confirmed', at: at(1) }, container_stage: { state: 'confirmed', at: at(5) } },
      { container_stage: { state: 'confirmed', at: at(5) }, last_provision_error: `start refused: ${RISEN}`, last_provision_error_at: at(80) },
      { container_stage: { state: 'confirmed', at: at(5) }, last_provision_error: `start refused: ${RISEN}`, last_provision_error_at: at(80) },
    ],
  });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    await assert.rejects(
      h.ag.agent.waitForMint(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 }),
      (e) => e instanceof RequestRefusedError && e.request === 'start' && e.reason === RISEN,
    );
  } finally { await h.close(); }
});

test('a deploy failure reads as before, in waitForMint', async () => {
  const h = await harness({
    stageRows: [
      {},
      { storage_stage: { state: 'confirmed', at: at(1) }, container_stage: { state: 'failed', at: at(50), reason: 'image_hash not in validFrameworkHashes' } },
      { storage_stage: { state: 'confirmed', at: at(1) }, container_stage: { state: 'failed', at: at(50), reason: 'image_hash not in validFrameworkHashes' } },
    ],
  });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    await assert.rejects(
      h.ag.agent.waitForMint(SEAL, { before, pollIntervalMs: 4, timeoutMs: 3000 }),
      (e) => !(e instanceof RequestRefusedError) && /waitForMint/.test(e.message) && /image_hash not in validFrameworkHashes/.test(e.message),
    );
  } finally { await h.close(); }
});

test('an attestor from before this round: every wait as today', async () => {
  const row = {
    seal_id: SEAL, agent_id: 42, phase: 'stopped', sandbox_id: 'sb-1', framework: '0g-harness',
    container_stage: { state: 'stopped', at: at(5) },
  };
  const h = await harness({ stageRows: [row, row], listRows: [row] });
  try {
    const before = await h.ag.agent.readStages(SEAL);
    await assert.rejects(
      h.ag.agent.waitForRunning(SEAL, { before, pollIntervalMs: 3, timeoutMs: 40 }),
      (e) => !(e instanceof RequestRefusedError) && /not running within/.test(e.message),
    );
  } finally { await h.close(); }
});

test('agent.stop wait: the first row that answers is the baseline, an old refusal in it does not count', async () => {
  let gets = 0;
  let stopped = false;
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && url.pathname === '/config') {
      return json(200, { sandbox_provider_addr: '0x' + '77'.repeat(20), sandbox_snapshot: '0g-sealed' });
    }
    if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
      gets += 1;
      if (!stopped) return json(500, { error: 'no row' });
      if (gets === 2) return json(200, refusedRow('running', 'stop', 'the broker says no', -100, -200));
      return json(200, { seal_id: SEAL, agent_id: 42, phase: 'stopped', sandbox_id: 'sb-1', container_stage: { state: 'stopped', at: at(60) } });
    }
    if (req.method === 'POST' && url.pathname === '/stop') { stopped = true; return json(202, { ok: true }); }
    json(404, { error: 'not found' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ag = new AgentDNA({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + 'cc'.repeat(20) },
    chain: { id: 16602 },
    account: { address: OWNER },
    walletClient: { signMessage: async () => SIG, account: { address: OWNER } },
  });
  try {
    const r = await ag.agent.stop(SEAL, 'sb-1', { wait: 'stopped', pollIntervalMs: 4, timeoutMs: 3000 });
    assert.equal(r.phase, 'stopped');
  } finally {
    await new Promise((rr) => server.close(rr));
  }
});

const { pollRunning, lifecycleBaseline, agentCardView, waitStopInterruptible, stopEndedText } = await import('../dist/cli/commands/interactive.js');

const SEAL2 = `0x${'5e'.repeat(32)}`;
const T1 = Date.parse('2026-11-01T10:00:00Z');
const at2 = (s) => new Date(T1 + s * 1000).toISOString();

async function pollAttestor(rows) {
  let i = 0;
  const server = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/config') return res.end(JSON.stringify({ sandbox_proxy_addr: 'proxy.example:80' }));
    if (req.url === `/deployment/${SEAL2}`) {
      const row = rows[Math.min(i, rows.length - 1)];
      i += 1;
      return res.end(JSON.stringify(row));
    }
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

async function quiet(run) {
  const orig = process.stdout.write.bind(process.stdout);
  process.stdout.write = (c, ...rest) => (typeof c === 'string' && c.includes('…') ? true : orig(c, ...rest));
  try {
    return await run();
  } finally {
    process.stdout.write = orig;
  }
}

const prow = (phase, sandbox, stage, extra = {}) => ({ phase, sandbox_id: sandbox, container_stage: stage, ...extra });
const pfast = (baseline, request) => ({ baseline, intervalMs: 5, ...(request ? { request } : {}) });

test('pollRunning: a refused reset that changed nothing says what was not done and what holds', async () => {
  const running = prow('running', 'sb-old', { state: 'confirmed', at: at2(5) });
  const refused = prow('running', 'sb-old', { state: 'confirmed', at: at2(5) }, {
    last_provision_error: `reset refused: ${RISEN}`, last_provision_error_at: at2(30),
  });
  const a = await pollAttestor([running, refused]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    await assert.rejects(
      quiet(() => pollRunning(a.url, SEAL2, '42', 4000, undefined, pfast(baseline, 'reset'))),
      (e) => /agent 42 was not reset: the price has risen above the highest you signed for/.test(e.message)
        && /it still runs in its old sandbox/.test(e.message),
    );
  } finally { a.close(); }
});

test('pollRunning: a refused start of a sandbox given back says the way to bring it back', async () => {
  const stopped = prow('stopped', 'sb-1', { state: 'stopped', at: at2(40) });
  const refused = prow('stopped', 'sb-1', { state: 'stopped', at: at2(40) }, {
    last_provision_error: 'start refused: the 0G account has no money left', last_provision_error_at: at2(70),
  });
  const a = await pollAttestor([stopped, refused]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    await assert.rejects(
      quiet(() => pollRunning(a.url, SEAL2, '42', 4000, undefined, pfast(baseline, 'start'))),
      (e) => /agent 42 was not started: the 0G account has no money left/.test(e.message)
        && /it is stopped; start 42 brings it back/.test(e.message),
    );
  } finally { a.close(); }
});

test('pollRunning: a refusal that already sat in the row does not count', async () => {
  const refused = prow('stopped', 'sb-1', { state: 'stopped', at: at2(40) }, {
    last_provision_error: 'start refused: old refusal', last_provision_error_at: at2(50),
  });
  const a = await pollAttestor([refused]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    assert.equal(baseline.refusedAt, at2(50));
    await assert.rejects(
      quiet(() => pollRunning(a.url, SEAL2, '42', 120, undefined, pfast(baseline, 'start'))),
      (e) => !/was not (started|reset)/.test(e.message) && /had not started this request|timed out/.test(e.message),
    );
  } finally { a.close(); }
});

test('pollRunning: a first start is refused in the words of a reset, and says so at once', async () => {
  for (const sandbox of [undefined, null]) {
    const none = prow('offline', sandbox, { state: 'not_started' });
    const refused = prow('offline', sandbox, { state: 'not_started' }, {
      last_provision_error: 'reset refused: nobody offers a sandbox at the price you signed for', last_provision_error_at: at2(30),
    });
    const a = await pollAttestor([none, none, refused]);
    try {
      const baseline = await lifecycleBaseline(a.url, SEAL2);
      await assert.rejects(
        quiet(() => pollRunning(a.url, SEAL2, '42', 4000, undefined, pfast(baseline, 'start'))),
        (e) => /agent 42 was not started: nobody offers a sandbox at the price you signed for/.test(e.message)
          && /run `start 42` again/.test(e.remedy ?? ''),
      );
    } finally { a.close(); }
  }
});

const noRoom = (verb, s) => ({ last_provision_error: `${verb} refused: the sandbox provider has no room`, last_provision_error_at: at2(s) });

test('pollRunning: what the request before this one was refused for does not end the wait', async () => {
  for (const [request, before, up] of [['reset', 'start', 'sb-new'], ['start', 'reset', 'sb-old']]) {
    const a = await pollAttestor([
      prow('stopped', 'sb-old', { state: 'stopped', at: at2(0), reason: 'user_stop' }),
      prow('deploying', 'sb-old', { state: 'submitted', at: at2(10) }),
      prow('stopped', 'sb-old', { state: 'stopped', at: at2(12), reason: 'no room' }, noRoom(before, 12)),
      prow('stopped', 'sb-old', { state: 'stopped', at: at2(12), reason: 'no room' }, noRoom(before, 12)),
      prow('stopped', 'sb-old', { state: 'stopped', at: at2(12), reason: 'no room' }, noRoom(before, 12)),
      prow('deploying', up, { state: 'submitted', at: at2(20) }, noRoom(before, 12)),
      prow('running', up, { state: 'confirmed', at: at2(30) }, noRoom(before, 12)),
    ]);
    try {
      const baseline = await lifecycleBaseline(a.url, SEAL2);
      const r = await quiet(() => pollRunning(a.url, SEAL2, '42', 9000, undefined, { ...pfast(baseline, request), intervalMs: 40 }));
      assert.match(r.url, new RegExp(up), request);
    } finally { a.close(); }
  }
});

test('pollRunning: when nothing follows the refusal of another request, its reason ends the wait soon', async () => {
  const a = await pollAttestor([
    prow('stopped', 'sb-old', { state: 'stopped', at: at2(0), reason: 'user_stop' }),
    prow('deploying', 'sb-old', { state: 'submitted', at: at2(10) }),
    prow('stopped', 'sb-old', { state: 'stopped', at: at2(12), reason: 'no room' }, noRoom('reset', 12)),
  ]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    const began = Date.now();
    await assert.rejects(
      quiet(() => pollRunning(a.url, SEAL2, '42', 9000, undefined, pfast(baseline, 'start'))),
      (e) => /agent 42 did not start: the sandbox provider has no room/.test(e.message),
    );
    const took = Date.now() - began;
    assert.ok(took >= 150 && took < 5000, `${took} ms`);
  } finally { a.close(); }
});

test('pollRunning: after another request was refused, this one still says why it ended itself', async () => {
  const a = await pollAttestor([
    prow('stopped', 'sb-old', { state: 'stopped', at: at2(0), reason: 'user_stop' }),
    prow('deploying', 'sb-old', { state: 'submitted', at: at2(10) }),
    prow('stopped', 'sb-old', { state: 'stopped', at: at2(12), reason: 'no room' }, noRoom('reset', 12)),
    prow('deploying', 'sb-old', { state: 'submitted', at: at2(20) }, noRoom('reset', 12)),
    prow('stopped', 'sb-old', { state: 'stopped', at: at2(30), reason: 'the agent reported an error: its model key is refused' }, noRoom('reset', 12)),
  ]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    await assert.rejects(
      quiet(() => pollRunning(a.url, SEAL2, '42', 4000, undefined, pfast(baseline, 'start'))),
      (e) => /agent 42 did not start: the agent reported an error: its model key is refused/.test(e.message),
    );
  } finally { a.close(); }
});

test('pollRunning: a reset of an agent that is still starting ends with the new sandbox, not when the old one is up', async () => {
  const a = await pollAttestor([
    prow('deploying', 'sb-old', { state: 'submitted', at: at2(0) }),
    prow('running', 'sb-old', { state: 'confirmed', at: at2(2) }),
    prow('deploying', 'sb-old', { state: 'submitted', at: at2(3) }),
    prow('running', 'sb-old', { state: 'confirmed', at: at2(4) }),
    prow('deploying', 'sb-new', { state: 'submitted', at: at2(5) }),
    prow('running', 'sb-new', { state: 'confirmed', at: at2(20) }),
  ]);
  try {
    const baseline = await lifecycleBaseline(a.url, SEAL2);
    const r = await quiet(() => pollRunning(a.url, SEAL2, '42', 4000, undefined, pfast(baseline, 'reset')));
    assert.match(r.url, /sb-new/);
  } finally { a.close(); }
});

test('pollRunning without a request keeps a deploy failure as before', async () => {
  const a = await pollAttestor([prow('offline', 'sb-1', { state: 'failed', at: at2(0), reason: 'sandbox error' })]);
  try {
    await assert.rejects(quiet(() => pollRunning(a.url, SEAL2, '7', 4000, undefined, pfast(undefined))), /did not start: sandbox error/);
  } finally { a.close(); }
});

test('agentCardView: a refusal shows as one warning line', async () => {
  const v = agentCardView({
    agentId: '42', phase: 'stopped',
    card: { lastRefused: { request: 'start', reason: 'the 0G account has no money left' } },
  });
  assert.ok(v.alerts.some((a) => a === 'the last start was refused: the 0G account has no money left'), JSON.stringify(v.alerts));
  const plain = agentCardView({ agentId: '42', phase: 'stopped', card: {} });
  assert.equal(plain.alerts.some((a) => /was refused/.test(a)), false);
});

test('stopEndedText: stopped only for the phase stopped, else what it is now', async () => {
  assert.equal(stopEndedText('42', 'stopped'), 'agent 42 stopped');
  assert.equal(stopEndedText('42', 'offline'), 'agent 42 is now offline');
});

test('waitStopInterruptible: an ended wait returns null, so no last line follows', async () => {
  const { StopWaitCancelledError } = await import('../dist/AgenticID.js');
  const irq = { streaming: null, onEscape: () => {}, cancelWait: () => false };
  const r = await waitStopInterruptible(irq, async (signal) => {
    throw new StopWaitCancelledError();
  });
  assert.equal(r, null, `the ended wait returns null, not ${String(r)}`);
});
