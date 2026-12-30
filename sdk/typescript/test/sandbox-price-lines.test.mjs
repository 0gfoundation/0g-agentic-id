import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { toFunctionSelector, encodeAbiParameters } from 'viem';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-price-lines-xdg';

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'11'.repeat(32)}`;
const ME = privateKeyToAccount(KEY).address;
const SEAL = `0x${'42'.repeat(32)}`;
const SEAL2 = `0x${'43'.repeat(32)}`;
const SEAL3 = `0x${'44'.repeat(32)}`;
const CONTAINER = 'https://8080-sb-1.proxy.example';
const PAYER = `0x${'12'.repeat(20)}`;
const PAYER_SHORT = '0x1212…1212';
const BROKER = { app_id: 'broker-app', url: 'https://broker.example', signer: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' };
const OFFER = { snapshot: '0g-sealed', hourly_micros: 10800, stopped_hourly_micros: 200, providers: 2 };

const { AgentDNA } = await import('../dist/index.js');
const { agentCardView: cardFromCli } = await import('../dist/cli/commands/interactive.js');
const {
  usdPerHour, accountPriceLine, accountPhasePrice, accountAgentsPriceLine,
} = await import('../dist/cli/payFrom.js');

test('usdPerHour: dollars per hour, never rounded down', () => {
  assert.equal(usdPerHour(15000), '$0.015/h');
  assert.equal(usdPerHour(600), '$0.0006/h');
  assert.equal(usdPerHour(1234567), '$1.24/h');
  assert.equal(usdPerHour(1234), '$0.001234/h');
  assert.equal(usdPerHour(10), '$0.00001/h');
  assert.equal(usdPerHour(100), '$0.0001/h');
});

test('accountPriceLine: both prices and the limit it signs for', () => {
  assert.equal(
    accountPriceLine({ hourlyMicros: 15000, stoppedHourlyMicros: 600 }, 22500),
    '0G account: $0.015/h while it runs, $0.0006/h while it is stopped. You sign for at most $0.0225/h.',
  );
  assert.equal(
    accountPriceLine({ hourlyMicros: 10800, stoppedHourlyMicros: null }, 16200),
    '0G account: $0.0108/h while it runs. You sign for at most $0.0162/h.',
  );
});

test('accountPhasePrice: by the phase, unknown stays unknown', () => {
  assert.equal(accountPhasePrice('running', 15000, 600, PAYER), `$0.015/h from the 0G account ${PAYER_SHORT}`);
  assert.equal(accountPhasePrice('stopped', 15000, 600, PAYER), `$0.0006/h for its disk from the 0G account ${PAYER_SHORT}`);
  assert.equal(accountPhasePrice('running', null, 600, PAYER), null);
  assert.equal(accountPhasePrice('stopped', 15000, null, PAYER), null);
  assert.equal(accountPhasePrice('offline', 15000, 600, PAYER), null);
});

test('accountAgentsPriceLine: the sum, deposit rows out, unknown said', () => {
  const rows = [
    { phase: 'running', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
    { phase: 'running', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
    { phase: 'stopped', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
    { phase: 'running', payFrom: 'deposit', placement: null },
  ];
  assert.equal(
    accountAgentsPriceLine(rows),
    'from a 0G account 3 agents, 2 running — $0.0306/h together, paid there, not here',
  );
  const withUnknown = [
    ...rows.slice(0, 2),
    { phase: 'stopped', payFrom: '0g-account', placement: { hourlyMicros: null, stoppedHourlyMicros: null } },
  ];
  assert.equal(
    accountAgentsPriceLine(withUnknown),
    'from a 0G account 3 agents, 2 running — $0.03/h together, 1 at a price not known, paid there, not here',
  );
  const none = [
    { phase: 'running', payFrom: 'deposit', placement: null },
    { phase: 'offline', payFrom: null, placement: null },
  ];
  assert.equal(accountAgentsPriceLine(none), null);
});

test('a placement carries both prices, null when the row has none', async () => {
  const row = (placement) => [{ seal_id: SEAL, agent_id: 42, phase: 'running', sandbox_id: 'sb-1', framework: '0g-harness', ...(placement ? { placement } : {}) }];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (b) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && url.pathname.startsWith('/deployments')) {
      return json(row({ payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 10800, stopped_hourly_micros: 200 }));
    }
    if (req.method === 'GET' && url.pathname === '/config') return json({ sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_snapshot: '0g-sealed' });
    json(404, {});
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${server.address().port}`, addresses: { agenticID: '0x' + 'cc'.repeat(20) } });
  try {
    const rows = await ag.agent.listDeployments();
    assert.deepEqual(rows[0].placement?.hourlyMicros, 10800);
    assert.deepEqual(rows[0].placement?.stoppedHourlyMicros, 200);
  } finally { await new Promise((r) => server.close(r)); }
  const server2 = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (b) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && url.pathname.startsWith('/deployments')) {
      return json(row({ payer: PAYER, provider_app_id: 'p', preview_urls: {} }));
    }
    json(404, {});
  });
  await new Promise((r) => server2.listen(0, '127.0.0.1', r));
  const ag2 = new AgentDNA({ attestorUrl: `http://127.0.0.1:${server2.address().port}`, addresses: { agenticID: '0x' + 'cc'.repeat(20) } });
  try {
    const rows = await ag2.agent.listDeployments();
    assert.equal(rows[0].placement?.hourlyMicros, null);
    assert.equal(rows[0].placement?.stoppedHourlyMicros, null);
  } finally { await new Promise((r) => server2.close(r)); }
});

test('the card money line, framed and plain: the price that runs up now', () => {
  const card = { gasWei: 500000000000000000n, hourlyMicros: 15000, stoppedHourlyMicros: 600, payer: PAYER };
  assert.equal(
    cardFromCli({ agentId: '636', phase: 'running', card: { ...card }, payFrom: '0g-account' }).money,
    `agent wallet 0.5 OG · $0.015/h from the 0G account ${PAYER_SHORT}`,
  );
  assert.equal(
    cardFromCli({ agentId: '636', phase: 'stopped', card: { ...card }, payFrom: '0g-account' }).money,
    `agent wallet 0.5 OG · $0.0006/h for its disk from the 0G account ${PAYER_SHORT}`,
  );
  assert.equal(
    cardFromCli({ agentId: '636', phase: 'running', card: { gasWei: 500000000000000000n }, payFrom: '0g-account' }).money,
    'agent wallet 0.5 OG · sandbox paid from the 0G account',
  );
  assert.equal(
    cardFromCli({ agentId: '636', phase: 'running', card: { gasWei: 500000000000000000n, prepaidWei: 1n }, payFrom: 'deposit' }).money,
    'agent wallet 0.5 OG · prepaid <0.001 OG',
  );
});

/** Types `input` into the shell. What it says up to a start or a reset is all that is looked at: no agent comes up here. */
const run = (att, input) => new Promise((resolve, reject) => {
  const home = mkdtempSync(join(tmpdir(), 'sandbox-price-lines-'));
  const child = spawn(process.execPath, [MAIN], {
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), NO_COLOR: '1', AGENTIC_ATTESTOR_URL: att.url, AGENTIC_PRIVATE_KEY: KEY },
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  let stdout = '';
  child.stderr.on('data', () => {});
  child.stdout.on('data', (d) => (stdout += d));
  child.on('error', reject);
  const t = setTimeout(() => { child.kill('SIGKILL'); }, 25000);
  att.startSent.then(() => setTimeout(() => child.kill('SIGKILL'), 300));
  child.on('close', (code) => { clearTimeout(t); resolve({ code, stdout }); });
});

function attestor({ rows = [], phase = 'stopped', way = 'account', placement, offer = OFFER, images } = {}) {
  let startCame;
  const startSent = new Promise((resolve) => { startCame = resolve; });
  const log = [];
  let image = images?.first;
  let stopped = false;
  const base = (seal, id, over = {}) => ({
    seal_id: seal, agent_id: id, phase, framework: '0g-harness', owner: ME,
    agent_card: { name: 'st', url: `${CONTAINER}/hello` }, sandbox_id: 'sb-1', sandbox_way: way,
    ...(placement ? { placement } : {}), created_at: '2026-12-01T00:00:00Z', settings_version: 2,
    container_stage: { state: 'stopped', at: '2026-12-24T10:00:00Z' },
    ...over,
  });
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://x');
      const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      let parsed = null;
      try { parsed = body ? JSON.parse(body) : null; } catch { parsed = null; }
      log.push({ method: req.method, path: url.pathname, body: parsed });
      const json = (status, b) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
      if (req.method === 'GET' && url.pathname === '/config') {
        return json(200, {
          chain_id: 31337, chain_rpc: `http://127.0.0.1:${server.address().port}/rpc`,
          frameworks: [{ name: '0g-harness', ...(image ? { image } : {}) }], sandbox_provider_addr: `0x${'77'.repeat(20)}`,
          sandbox_grantee: `0x${'ee'.repeat(20)}`, sandbox_broker: BROKER,
          sandbox_endpoint: `http://127.0.0.1:${server.address().port}`,
        });
      }
      if (req.method === 'GET' && url.pathname === '/sandbox-offer') {
        if (images) image = images.then;
        return json(200, typeof offer === 'function' ? offer(log.filter((l) => l.path === '/sandbox-offer').length) : offer);
      }
      if (req.method === 'GET' && url.pathname === '/agentcard/42') return json(200, { url: `${CONTAINER}/hello` });
      if (req.method === 'GET' && url.pathname.startsWith('/deployments')) {
        return json(200, rows.length ? rows : [base(SEAL, 42)]);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, (rows[0] ?? base(SEAL, 42)), stopped
          ? { phase: 'running', agent_card: { name: 'st', url: `${CONTAINER}/hello` }, container_stage: { state: 'confirmed', at: '2026-12-24T10:01:00Z' }, sandbox_id: 'sb-2' }
          : {});
      }
      const SEL_SERVICES = toFunctionSelector('services(address)');
      const SEL_GETBAL = toFunctionSelector('getBalance(address,address)');
      const SEL_SEAL = toFunctionSelector('getAgentSeal(uint256)');
      if (url.pathname === '/rpc') {
        const encStr = (s) => {
          const h = Buffer.from(s, 'utf-8').toString('hex');
          return '0x' + '20'.padStart(64, '0') + BigInt(s.length).toString(16).padStart(64, '0') + h;
        };
        const one = (r) => {
          const cdata = r?.params?.[0]?.data ?? '';
          if (cdata.startsWith(SEL_SERVICES)) {
            return { jsonrpc: '2.0', id: r.id, result: encodeAbiParameters(
              [{ type: 'string' }, { type: 'string' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }],
              ['https://p.example', 'app-sb', 1n, 1n, 0n],
            ) };
          }
          if (cdata.startsWith(SEL_GETBAL)) {
            return { jsonrpc: '2.0', id: r.id, result: encodeAbiParameters(
              [{ type: 'uint256' }, { type: 'uint256' }, { type: 'uint256' }], [10n ** 18n, 0n, 0n],
            ) };
          }
          if (cdata.startsWith(SEL_SEAL)) {
            return { jsonrpc: '2.0', id: r.id, result: '0x' + '12'.repeat(20).padStart(64, '0') };
          }
          if (r.method === 'eth_chainId') return { jsonrpc: '2.0', id: r.id, result: '0x7a69' };
          if (r.method === 'eth_getBalance') return { jsonrpc: '2.0', id: r.id, result: '0x8ac7230489e7ffff' };
          if (r.method === 'eth_getCode') return { jsonrpc: '2.0', id: r.id, result: '0x00' };
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('tokenURI(uint256)')) {
            return { jsonrpc: '2.0', id: r.id, result: encStr(`http://127.0.0.1:${server.address().port}/agentcard/42`) };
          }
          if (r.method === 'eth_call' && (r.params?.[0]?.data ?? '').slice(0, 10) === toFunctionSelector('isAcknowledged(address,string)')) {
            return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(63)}1` };
          }
          return { jsonrpc: '2.0', id: r.id, result: `0x${'0'.repeat(64)}` };
        };
        return json(200, Array.isArray(parsed) ? parsed.map(one) : one(parsed));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/settings')) return json(200, { settings: { provider: '0g-compute' }, version: 1 });
      if (req.method === 'GET' && url.pathname === '/sandbox-grant') return json(200, { grantee: `0x${'ee'.repeat(20)}`, grant: { owner: ME, grantee: 'g', actions: ['create', 'start', 'stop', 'delete'], valid_until: Math.floor(Date.now() / 1000) + 86400, created_at: 1 } });
      if (req.method === 'GET' && url.pathname === '/api/balance') return json(200, { balance: '0x8ac7230489e7ffff', reserved: '0x0', outstanding_debt: '0x0', pending_settlement: '0x0', available: '0x8ac7230489e7ffff' });
      if (req.method === 'POST' && (url.pathname === '/reset' || url.pathname === '/start')) { stopped = true; startCame(); return json(202, { ok: true }); }
      if (req.method === 'POST') return json(202, { ok: true });
      json(404, { error: 'not found' });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    url: `http://127.0.0.1:${server.address().port}`,
    log,
    startSent,
    offers: () => log.filter((l) => l.path === '/sandbox-offer').length,
    resets: () => log.filter((l) => l.path === '/reset'),
    close: () => { server.closeAllConnections?.(); server.close(); },
  })));
}

const limitOf = (reqs) => {
  const env = reqs[reqs.length - 1]?.body?.sandbox_envelope;
  assert.ok(env?.signed_message_b64, 'the reset carried a signed envelope');
  return JSON.parse(Buffer.from(env.signed_message_b64, 'base64').toString('utf8')).payload.max_hourly_micros;
};

test('reset payed by the 0G account: the price is on the screen, then the same number is signed', async () => {
  const att = await attestor({ phase: 'stopped', placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {} } });
  try {
    const r = await run(att, 'reset 42\n\nquit\n');
    assert.match(r.stdout, /0G account: \$0\.0108\/h while it runs, \$0\.0002\/h while it is stopped\. You sign for at most \$0\.0162\/h\./, r.stdout);
    assert.equal(limitOf(att.resets()), 16200);
  } finally { att.close(); }
});

test('a price that changes with every look at it: the one on the screen is the one that is signed', async () => {
  const offline = { seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME, agent_card: { name: 'off', url: `${CONTAINER}/hello` }, created_at: '2026-12-01T00:00:00Z' };
  for (const [command, p] of [
    ['reset 42\n\n', { phase: 'stopped', placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {} } }],
    ['start 42\n1\n', { rows: [offline] }],
  ]) {
    const att = await attestor({ ...p, offer: (n) => ({ ...OFFER, hourly_micros: 10_000 * n }) });
    try {
      const r = await run(att, `${command}quit\n`);
      const [, named] = r.stdout.match(/You sign for at most \$([\d.]+)\/h\./) ?? assert.fail(r.stdout);
      assert.equal(limitOf(att.log.filter((l) => l.path === '/reset' || l.path === '/start')), Math.round(Number(named) * 1e6), command);
    } finally { att.close(); }
  }
});

test('a deposit reset sees no price line, no offer read, no limit signed', async () => {
  const att = await attestor({ phase: 'stopped', way: 'deposit' });
  try {
    const r = await run(att, 'reset 42\n\nquit\n');
    assert.doesNotMatch(r.stdout, /0G account: \$|You sign for at most/, r.stdout);
    assert.equal(att.offers(), 0);
    assert.ok(att.resets().length, `no reset request was sent: ${r.stdout}`);
    const payload = JSON.parse(Buffer.from(att.resets()[0].body.sandbox_envelope.signed_message_b64, 'base64').toString('utf8')).payload;
    assert.equal('max_hourly_micros' in payload, false, 'a deposit create signs no limit');
  } finally { att.close(); }
});

test('reset: a dearer price than the one it replaces says now first', async () => {
  const att = await attestor({ phase: 'running', placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 10000, stopped_hourly_micros: 100 } });
  try {
    const r = await run(att, 'reset 42\n\nquit\n');
    assert.match(r.stdout, /now \$0\.01\/h\n0G account: \$0\.0108\/h while it runs/, r.stdout);
    assert.equal(limitOf(att.resets()), 16200);
  } finally { att.close(); }
});

test('start of a sandbox-less agent on the 0G account: the price line, then the signed limit', async () => {
  const att = await attestor({ rows: [{ seal_id: SEAL, agent_id: 42, phase: 'offline', framework: '0g-harness', owner: ME, agent_card: { name: 'off', url: `${CONTAINER}/hello` }, created_at: '2026-12-01T00:00:00Z' }] });
  try {
    const r = await run(att, 'start 42\n1\nquit\n');
    assert.match(r.stdout, /0G account: \$0\.0108\/h while it runs/, r.stdout);
    const starts = att.log.filter((l) => l.path === '/start');
    const env = starts[starts.length - 1]?.body?.sandbox_envelope;
    assert.ok(env?.signed_message_b64, `the start carried a signed envelope: ${JSON.stringify(starts.map((x) => x.body))}`);
    const startPayload = JSON.parse(Buffer.from(env.signed_message_b64, 'base64').toString('utf8'));
    assert.equal(startPayload.payload.max_hourly_micros, 16200);
  } finally { att.close(); }
});

test('status: the price that runs up now, by the phase', async () => {
  const att = await attestor({
    phase: 'running',
    placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 15000, stopped_hourly_micros: 600 },
  });
  try {
    const r = await run(att, 'status 0x4242424242\nquit\n');
    assert.match(r.stdout, new RegExp(`price: {5}\\$0\\.015/h from the 0G account ${PAYER_SHORT}`), r.stdout);
  } finally { att.close(); }
  const att2 = await attestor({
    phase: 'stopped',
    placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 15000, stopped_hourly_micros: 600 },
  });
  try {
    const r = await run(att2, 'status 0x4242424242\nquit\n');
    assert.match(r.stdout, new RegExp(`price: {5}\\$0\\.0006/h for its disk from the 0G account ${PAYER_SHORT}`), r.stdout);
  } finally { att2.close(); }
});

test('balance: the account line is the sum of what its agents run up (function level)', async () => {
  const rows = [
    { phase: 'running', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
    { phase: 'running', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
    { phase: 'stopped', payFrom: '0g-account', placement: { hourlyMicros: 15000, stoppedHourlyMicros: 600 } },
  ];
  assert.equal(accountAgentsPriceLine(rows), 'from a 0G account 3 agents, 2 running — $0.0306/h together, paid there, not here');
});

test('balance: an unknown price is out of the sum and said (function level)', async () => {
  assert.equal(
    accountAgentsPriceLine([
      { phase: 'stopped', payFrom: '0g-account', placement: { hourlyMicros: null, stoppedHourlyMicros: null } },
    ]),
    'from a 0G account 1 agent, 0 running — $0.00/h together, 1 at a price not known, paid there, not here',
  );
  assert.equal(accountAgentsPriceLine([{ phase: 'running', payFrom: 'deposit', placement: null }]), null);
});

test('/balance in the session: the price for its disk when it is stopped', async () => {
  const att = await attestor({
    phase: 'stopped',
    placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 15000, stopped_hourly_micros: 600 },
  });
  try {
    const r = await run(att, 'use 42\n/balance\n/back\nquit\n');
    assert.match(r.stdout, new RegExp(`sandbox — \\$0\\.0006/h for its disk from the 0G account ${PAYER_SHORT}, not from your sandbox deposit`), r.stdout);
  } finally { att.close(); }
});

test('a deposit customer sees no price line anywhere: balance, status, /balance, reset', async () => {
  const att = await attestor({ phase: 'stopped', way: 'deposit' });
  try {
    const r = await run(att, 'balance\nstatus 42\nuse 42\n/balance\n/back\nreset 42\nquit\n');
    assert.doesNotMatch(r.stdout, /\$0\.|You sign for at most|price:/, r.stdout);
    assert.equal(att.offers(), 0, 'no offer read for a deposit customer');
  } finally { att.close(); }
});

test('zero is a price: an offer of 0 and 0 reads $0.00/h and signs a limit of 1', async () => {
  const att = await attestor({
    phase: 'stopped',
    placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 0, stopped_hourly_micros: 0 },
    offer: { snapshot: '0g-sealed', hourly_micros: 0, stopped_hourly_micros: 0, providers: 1 },
  });
  try {
    const r = await run(att, 'reset 42\n\nquit\n');
    assert.match(r.stdout, /0G account: \$0\.00\/h while it runs, \$0\.00\/h while it is stopped\. You sign for at most \$0\.000001\/h\./, r.stdout);
    assert.equal(limitOf(att.resets()), 1, 'the signed limit is 1, never less');
  } finally { att.close(); }
});

test('a placement that says 0 is a price on the row; -1, 1.5 and "5" are not prices', async () => {
  const raw = (v) => ({ payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: v, stopped_hourly_micros: v });
  const rows = [0, -1, 1.5, '5'].map((v, i) => ({
    seal_id: `0x${String(i + 1).padStart(64, '0')}`, agent_id: 40 + i, phase: 'running', framework: '0g-harness', owner: ME,
    agent_card: { name: 'r', url: `${CONTAINER}/hello` }, sandbox_id: `sb-${i}`, sandbox_way: 'account',
    placement: raw(v), created_at: '2026-12-01T00:00:00Z',
  }));
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const json = (b) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    if (req.method === 'GET' && url.pathname.startsWith('/deployments')) return json(rows);
    if (req.method === 'GET' && url.pathname === '/config') return json({ sandbox_provider_addr: `0x${'77'.repeat(20)}`, sandbox_snapshot: '0g-sealed' });
    json(404, {});
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ag = new AgentDNA({ attestorUrl: `http://127.0.0.1:${server.address().port}`, addresses: { agenticID: '0x' + 'cc'.repeat(20) } });
  try {
    const listed = await ag.agent.listDeployments();
    assert.equal(listed[0].placement?.hourlyMicros, 0, '0 is a price');
    assert.equal(listed[0].placement?.stoppedHourlyMicros, 0, '0 is a price while stopped too');
    assert.equal(listed[1].placement?.hourlyMicros, null, '-1 is no price');
    assert.equal(listed[2].placement?.hourlyMicros, null, '1.5 is no price');
    assert.equal(listed[3].placement?.hourlyMicros, null, '"5" is no price');
    const line = accountAgentsPriceLine(listed.map((r0) => ({ phase: r0.phase, payFrom: '0g-account', placement: r0.placement })));
    assert.equal(line, 'from a 0G account 4 agents, 4 running — $0.00/h together, 3 at a price not known, paid there, not here', line);
  } finally { await new Promise((r) => server.close(r)); }
});

test('a release between the config read and the price read: what the price was read for is what is signed', async () => {
  const att = await attestor({
    phase: 'stopped',
    placement: { payer: PAYER, provider_app_id: 'p', preview_urls: {}, hourly_micros: 10800, stopped_hourly_micros: 200 },
    images: { first: 'img-old', then: 'img-new' },
    offer: { snapshot: 'img-new', hourly_micros: 90000, stopped_hourly_micros: 200, providers: 1 },
  });
  try {
    const r = await run(att, 'reset 42\n\nquit\n');
    const payload = JSON.parse(Buffer.from(att.resets()[0].body.sandbox_envelope.signed_message_b64, 'base64').toString('utf8')).payload;
    console.log('SIGNED:', JSON.stringify(payload));
    assert.equal(payload.snapshot, 'img-new', `the signed snapshot is the image the offer was read for (screen said: ${r.stdout.match(/0G account:.*\n/)?.[0]})`);
    assert.equal(payload.max_hourly_micros, 135000);
  } finally { att.close(); }
});

test('every phase with a placement is priced; only a price that is null is not known', () => {
  const row = (phase, placement) => ({ phase, payFrom: '0g-account', placement });
  const price = { hourlyMicros: 15000, stoppedHourlyMicros: 600 };
  const line = (rows) => accountAgentsPriceLine(rows);
  assert.equal(
    line([row('running', price), row('starting', price), row('offline', price)]),
    'from a 0G account 3 agents, 1 running — $0.045/h together, paid there, not here',
  );
  assert.equal(
    line([row('stopped', price)]),
    'from a 0G account 1 agent, 0 running — $0.0006/h together, paid there, not here',
  );
  assert.equal(
    line([row('starting', { hourlyMicros: 15000, stoppedHourlyMicros: null })]),
    'from a 0G account 1 agent, 0 running — $0.015/h together, paid there, not here',
  );
  assert.equal(
    line([row('stopped', { hourlyMicros: null, stoppedHourlyMicros: null })]),
    'from a 0G account 1 agent, 0 running — $0.00/h together, 1 at a price not known, paid there, not here',
  );
});
