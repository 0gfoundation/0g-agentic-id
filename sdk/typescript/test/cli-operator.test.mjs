import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { encodeAbiParameters, encodeFunctionData, getAddress, recoverMessageAddress, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { AgentDNA, delegationTypedData, parseDelegationRecord } from '../dist/index.js';
import { agenticIDAbi } from '../dist/abi.js';


const MAIN = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli', 'main.js');
const KEY = `0x${'42'.repeat(32)}`;
const OWNER = privateKeyToAccount(KEY);
const HOLDER = `0x${'77'.repeat(20)}`;
const SEAL = `0x${'5e'.repeat(32)}`;
const OTHER_SEAL = `0x${'6f'.repeat(32)}`;
const AGENT_SEAL = `0x${'a1'.repeat(20)}`;
const GET_SEAL_ID = encodeFunctionData({ abi: agenticIDAbi, functionName: 'getSealId', args: [0n] }).slice(0, 10);
const SEAL_CALL = encodeAbiParameters([{ type: 'bytes32' }], [SEAL]);
const isSealCall = (call) => call.method === 'eth_call' && String(call.params[0].data).startsWith(GET_SEAL_ID);

function run(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [MAIN, ...args], {
      env: { PATH: process.env.PATH, XDG_CONFIG_HOME: mkdtempSync(join(tmpdir(), 'agcli-operator-')), ...env },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function mockAttestor() {
  const seen = [];
  const rows = [
    { id: `0x${'11'.repeat(32)}`, kind: 'operator', owner: OWNER.address.toLowerCase(), holder: HOLDER.toLowerCase(), agents: [SEAL], permissions: ['start', 'logs'], issued_at: 1765851400, expires_at: 0, revoked: false, revoked_at: null, state: 'active' },
    { id: `0x${'22'.repeat(32)}`, kind: 'operator', owner: OWNER.address.toLowerCase(), holder: HOLDER.toLowerCase(), agents: [OTHER_SEAL], permissions: ['status'], issued_at: 1765851400, expires_at: 1765851500, revoked: false, revoked_at: null, state: 'expired' },
    { id: `0x${'33'.repeat(32)}`, kind: 'session', owner: OWNER.address.toLowerCase(), holder: HOLDER.toLowerCase(), agents: [], permissions: ['status'], issued_at: 1765851400, expires_at: 1766369800, revoked: true, revoked_at: 1765851600, state: 'revoked' },
    { id: `0x${'44'.repeat(32)}`, kind: 'operator', owner: OWNER.address.toLowerCase(), holder: HOLDER.toLowerCase(), agents: [SEAL], permissions: ['start'], issued_at: 1765851400, expires_at: 0, revoked: true, revoked_at: '2025-12-16T02:20:00Z', state: 'revoked' },
  ];
  let registered = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const text = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method, url: req.url, text, headers: req.headers });
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      if (url.pathname === '/config') return json(200, { chain_rpc: `http://127.0.0.1:${server.address().port}/rpc` });
      if (url.pathname === '/rpc') {
        const rpc = JSON.parse(text);
        const one = (r) => ({ jsonrpc: '2.0', id: r.id, result: r.method === 'eth_chainId' ? '0x1' : isSealCall(r) ? SEAL_CALL : `0x${'0'.repeat(64)}` });
        return json(200, Array.isArray(rpc) ? rpc.map(one) : one(rpc));
      }
      if (req.method === 'GET' && url.pathname.startsWith('/deployment/')) {
        const seal = url.pathname.slice('/deployment/'.length);
        return json(200, { seal_id: seal, agent_seal_addr: AGENT_SEAL, owner: OWNER.address, agent_id: '61' });
      }
      if (req.method === 'POST' && url.pathname === '/delegations') {
        const { record, signature } = JSON.parse(text);
        registered.push({ record, signature });
        return json(200, { ...record, revoked: false, revoked_at: null, first_seen: 't', last_seen: 't', state: 'active' });
      }
      if (req.method === 'GET' && url.pathname === '/delegations') {
        const message = req.headers['x-auth-message'];
        assert.match(message, new RegExp(`^0GDelegations:\\d+:0x[0-9a-f]{40}:${OWNER.address}:\\d+$`));
        assert.equal(getAddress(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] })), OWNER.address);
        return json(200, { owner: OWNER.address.toLowerCase(), delegations: [...rows, ...registered.map((r) => ({ ...r.record, revoked: false, revoked_at: null, state: 'active' }))] });
      }
      if (req.method === 'POST' && url.pathname === '/delegations/revoke-all') {
        const { owner, kind } = JSON.parse(text);
        const message = req.headers['x-auth-message'];
        return json(200, { ok: true, owner, kind, cutoff: 1 });
      }
      if (req.method === 'POST' && url.pathname === '/delegations/revoke') {
        const { owner, id } = JSON.parse(text);
        const message = req.headers['x-auth-message'];
        const parts = message.split(':');
        assert.equal(parts[0], '0GDelegationRevoke');
        assert.match(parts[1], /^\d+$/);
        assert.match(parts[2], /^0x[0-9a-f]{40}$/);
        assert.equal(parts[3], owner);
        assert.equal(parts[4], id);
        assert.match(parts[5], /^\d+$/);
        assert.equal(getAddress(await recoverMessageAddress({ message, signature: req.headers['x-auth-signature'] })), OWNER.address);
        return json(200, { ok: true, id, revoked: true });
      }
      json(404, { error: { code: 'not_found', message: `no route ${req.method} ${url.pathname}` } });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, seen, registered: () => registered })));
}

async function domainOf(port) {
  const ag = await AgentDNA.fromAttestor(`http://127.0.0.1:${port}`, { account: OWNER });
  return ag.delegations.domain();
}

const envOf = (port, extra = {}) => ({ AGENTIC_ATTESTOR_URL: `http://127.0.0.1:${port}`, AGENTIC_PRIVATE_KEY: KEY, ...extra });

test('operator issue signs once with the owner key, registers, and prints the record and signature as one JSON object', async () => {
  const s = await mockAttestor();
  try {
    const domain = await domainOf(s.server.address().port);
    const before = s.seen.length;
    const r = await run(['operator', 'issue', HOLDER, '--agents', SEAL, '--permissions', 'start,logs', '--json'], envOf(s.server.address().port));
    assert.equal(r.code, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.ok, true);
    assert.deepEqual(Object.keys(out.data).sort(), ['record', 'signature']);
    const record = parseDelegationRecord(out.data.record);
    assert.equal(record.kind, 'operator');
    assert.equal(getAddress(record.owner), OWNER.address);
    assert.equal(getAddress(record.holder), HOLDER);
    assert.deepEqual(record.agents, [SEAL]);
    assert.deepEqual(record.permissions, ['start', 'logs']);
    assert.equal(record.expires_at, 0);
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(record, domain), signature: out.data.signature })), OWNER.address);
    const posts = s.seen.slice(before).filter((c) => c.method === 'POST' && c.url === '/delegations');
    assert.equal(posts.length, 1);
    assert.deepEqual(JSON.parse(posts[0].text), { record, signature: out.data.signature });
    assert.equal(s.seen.slice(before).filter((c) => c.method === 'POST' && c.url === '/rpc' && JSON.parse(c.text).method === 'eth_signTypedData_v4').length, 0, 'the local key signs; nothing is asked of any node');
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator issue: --expires counts days, a decimal agentId resolves to its seal, text mode prints the one object', async () => {
  const s = await mockAttestor();
  try {
    const domain = await domainOf(s.server.address().port);
    const r = await run(['operator', 'issue', HOLDER, '--agents', '61', '--permissions', 'stop', '--expires', '30'], envOf(s.server.address().port));
    assert.equal(r.code, 0, r.stderr);
    const lines = r.stdout.trim().split('\n');
    const out = JSON.parse(lines[lines.length - 1]);
    assert.deepEqual(Object.keys(out).sort(), ['record', 'signature']);
    const record = parseDelegationRecord(out.record);
    assert.deepEqual(record.agents, [SEAL]);
    assert.equal(record.expires_at - record.issued_at, 30 * 86400);
    assert.equal(getAddress(await recoverTypedDataAddress({ ...delegationTypedData(record, domain), signature: out.signature })), OWNER.address);
    assert.ok(s.seen.some((c) => c.url === '/rpc' && isSealCall(JSON.parse(c.text))), 'the agentId was resolved on chain');
    assert.match(r.stderr, /hand this one object to the platform/);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator issue refuses bad input as a usage error before any request', async () => {
  const s = await mockAttestor();
  try {
    const port = s.server.address().port;
    const cases = [
      [['operator', 'issue'], /holder/],
      [['operator', 'issue', 'not-an-address', '--agents', SEAL, '--permissions', 'start'], /holder/],
      [['operator', 'issue', HOLDER, '--permissions', 'start'], /--agents/],
      [['operator', 'issue', HOLDER, '--agents', SEAL], /--permissions/],
      [['operator', 'issue', HOLDER, '--agents', SEAL, '--permissions', 'start,credentials'], /never carries credentials/],
      [['operator', 'issue', HOLDER, '--agents', SEAL, '--permissions', 'start', '--expires', '0'], /whole number of days/],
      [['operator', 'issue', HOLDER, '--agents', SEAL, '--permissions', 'start', '--expires', '1.5'], /whole number of days/],
      [['operator'], /issue, list or revoke/],
      [['operator', 'list', 'extra'], /takes no argument/],
      [['operator', 'revoke', '0x1234'], /record's id/],
    ];
    for (const [args, re] of cases) {
      const r = await run([...args, '--json'], envOf(port));
      assert.equal(r.code, 2, `${args.join(' ')}: ${r.stdout}${r.stderr}`);
      const out = JSON.parse(r.stdout);
      assert.equal(out.error.code, 'BAD_FLAG', args.join(' '));
      assert.match(out.error.message, re, args.join(' '));
      assert.match(out.error.remedy, /operator issue <holder>/);
    }
    assert.deepEqual(s.seen, []);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator list shows the owner\'s operator records with their state, leaving sessions out', async () => {
  const s = await mockAttestor();
  try {
    const port = s.server.address().port;
    const r = await run(['operator', 'list', '--json'], envOf(port));
    assert.equal(r.code, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out.data.map((d) => [d.id, d.state, d.permissions, d.revoked_at]), [
      [`0x${'11'.repeat(32)}`, 'active', ['start', 'logs'], null],
      [`0x${'22'.repeat(32)}`, 'expired', ['status'], null],
      [`0x${'44'.repeat(32)}`, 'revoked', ['start'], 1765851600],
    ]);
    assert.deepEqual(Object.keys(out.data[0]).sort(), ['agents', 'expires_at', 'holder', 'id', 'issued_at', 'permissions', 'revoked_at', 'state']);
    const text = await run(['operator', 'list'], envOf(port));
    assert.equal(text.code, 0);
    assert.match(text.stdout, new RegExp(`^0x${'11'.repeat(32)}  active`, 'm'));
    assert.match(text.stdout, /expired/);
    assert.match(text.stdout, /no expiry/);
    assert.match(text.stdout, new RegExp(`^0x${'44'.repeat(32)}  revoked .*revoked 2025-12-16T02:20:00.000Z$`, 'm'));
    assert.doesNotMatch(text.stdout, new RegExp(`0x${'33'.repeat(32)}`));
    const list = s.seen.find((c) => c.method === 'GET' && c.url.startsWith('/delegations?owner='));
    assert.ok(list.url.includes(`owner=${OWNER.address}`), list.url);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator revoke ends an id the attestor has not seen too, saying so', async () => {
  const s = await mockAttestor();
  try {
    const id = `0x${'99'.repeat(32)}`;
    const r = await run(['operator', 'revoke', id, '--json'], envOf(s.server.address().port));
    assert.equal(r.code, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out, { ok: true, data: { id, revoked: true } });
    const post = s.seen.find((c) => c.url === '/delegations/revoke');
    assert.ok(post, 'the revocation was stored so it can never act');
    assert.deepEqual(JSON.parse(post.text), { owner: OWNER.address, id });
    const text = await run(['operator', 'revoke', id], envOf(s.server.address().port));
    assert.equal(text.code, 0, text.stderr);
    assert.match(text.stdout, /not registered with the attestor; revoked, so it can never act/);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator revoke all ends every operator record the owner issued', async () => {
  const s = await mockAttestor();
  try {
    const r = await run(['operator', 'revoke', 'all', '--json'], envOf(s.server.address().port));
    assert.equal(r.code, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out, { ok: true, data: { kind: 'operator', revoked: true } });
    const post = s.seen.find((c) => c.url === '/delegations/revoke-all');
    assert.ok(post, 'no revoke-all reached the attestor');
    assert.deepEqual(JSON.parse(post.text), { owner: OWNER.address, kind: 'operator' });
    const message = post.headers['x-auth-message'];
    assert.match(message, /^0GDelegationRevokeAll:\d+:0x[0-9a-f]{40}:[^:]+:operator:\d+$/);
    assert.equal(getAddress(await recoverMessageAddress({ message, signature: post.headers['x-auth-signature'] })), OWNER.address);
    const text = await run(['operator', 'revoke', 'all'], envOf(s.server.address().port));
    assert.equal(text.code, 0, text.stderr);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('operator revoke revokes one record with the owner\'s signature', async () => {
  const s = await mockAttestor();
  try {
    const id = `0x${'11'.repeat(32)}`;
    const r = await run(['operator', 'revoke', id, '--json'], envOf(s.server.address().port));
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), { ok: true, data: { id, revoked: true } });
    const post = s.seen.find((c) => c.url === '/delegations/revoke');
    assert.deepEqual(JSON.parse(post.text), { owner: OWNER.address, id });
    const text = await run(['operator', 'revoke', id], envOf(s.server.address().port));
    assert.equal(text.code, 0);
    assert.equal(text.stdout.trim(), `revoked operator record ${id}`);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('every operator command needs the owner key: WALLET_REQUIRED, exit 3, no request', async () => {
  const s = await mockAttestor();
  try {
    const port = s.server.address().port;
    const noKey = { AGENTIC_ATTESTOR_URL: `http://127.0.0.1:${port}` };
    for (const args of [['operator', 'issue', HOLDER, '--agents', SEAL, '--permissions', 'start'], ['operator', 'list'], ['operator', 'revoke', `0x${'11'.repeat(32)}`]]) {
      const r = await run([...args, '--json'], noKey);
      assert.equal(r.code, 3, args.join(' '));
      const out = JSON.parse(r.stdout);
      assert.equal(out.error.code, 'WALLET_REQUIRED', args.join(' '));
    }
    assert.deepEqual(s.seen, []);
  } finally {
    s.server.closeAllConnections?.();
    s.server.close();
  }
});

test('--help lists the three operator commands and their flags', async () => {
  const r = await run(['--help']);
  assert.equal(r.code, 0);
  for (const text of ['operator issue <holder>', 'operator list', 'operator revoke <id>', '--agents <id,…>', '--permissions <name,…>', '--expires <days>']) {
    assert.ok(r.stdout.includes(text), text);
  }
});
