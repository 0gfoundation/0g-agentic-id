/**
 * Clone upstream merge, SDK side (docs/clone-merge.md), no network beyond a
 * local HTTP stub:
 *
 * - upstreamDigest is keccak256 of the 32-byte dataHashes concatenated in
 *   order — the same vector as sealed's merge.DigestHex over h32(1), h32(2)
 *   (sealed/internal/merge/upstream_test.go TestDigest: byte 0 and byte 31
 *   set to b);
 * - upstreamRecordOf reads the clone's `upstream` entry's dataDescription;
 * - mergeStatusOf maps the container's status JSON;
 * - upstreamOf reads the chain alone: no gate, not a clone, never merged, a
 *   record inherited from another source, merged and up to date, a newer
 *   version, a gate before 1.2.0 (mergeAllowed reverts → cloneSourceOf);
 * - mergeUpstream signs `0GSealMerge:<sealId>:<ts>:<sha256(body)>:<audience>`
 *   over the body `{}` and sends the window's instance; upstreamMergeStatus
 *   signs `0GSealMerge:<sealId>:<ts>:<audience>` with no body, and reads a
 *   404 `no_merge` as null.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { ExecutionRevertedError, keccak256, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

import { AgenticIDClient, MERGED_ROLES, cloneGateAbi, mergeEnded, mergeStatusOf, mergedRoleHashes, upstreamDigest, upstreamRecordOf } from '../dist/index.js';
import { AgentApi } from '../dist/AgenticID.js';
import { findMintBlock, mintedOnRetiredFramework } from '../dist/UpstreamMerge.js';

const ACCOUNT = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const SEAL = `0x${'7d'.repeat(32)}`;
const AGENTIC_ID = '0x00000000000000000000000000000000000000A9';
const GATE = '0x0000000000000000000000000000000000000C9A';
const ZERO = '0x0000000000000000000000000000000000000000';

/** sealed's test hash: byte 0 and byte 31 set to b. */
const h32 = (b) => `0x${b.toString(16).padStart(2, '0')}${'00'.repeat(30)}${b.toString(16).padStart(2, '0')}`;
/** upstreamDigest([h32(1), h32(2)]), as sealed's merge.DigestHex computes it. */
const VECTOR_12 = '0x28faffb31be2af2ee4492554f3173df559d1e66aab67b77d0b87c31d0c479b6f';

// ── the digest and the record ──

test('upstreamDigest: keccak256 of the hashes concatenated in order (sealed\'s vector)', () => {
  assert.equal(upstreamDigest([h32(1), h32(2)]), VECTOR_12);
  assert.notEqual(upstreamDigest([h32(2), h32(1)]), VECTOR_12, 'order matters');
  assert.equal(upstreamDigest([]), keccak256('0x'), 'an empty version digests the empty string');
  assert.throws(() => upstreamDigest(['0x1234']), /not a 32-byte hash/);
});

const desc = (role, extra = {}) => JSON.stringify({ role, storage_ptr: { root_hash: '0x00', indexer: 'i', size: 1 }, encryption: 'AES-GCM-256', ...extra });

test('upstreamRecordOf: the upstream entry\'s source and digest; none without a parsable one', () => {
  const upper = `0x${VECTOR_12.slice(2).toUpperCase()}`;
  const entries = [
    { dataDescription: desc('framework'), dataHash: h32(1) },
    { dataDescription: 'persona', dataHash: h32(2) },
    { dataDescription: desc('upstream', { upstream: { source: '7', digest: upper } }), dataHash: h32(3) },
  ];
  assert.deepEqual(upstreamRecordOf(entries), { source: 7n, digest: VECTOR_12, deferred: 0 });
  // The units the last merge left for the owner: a positive count, else 0.
  const left = (deferred) => upstreamRecordOf([{ dataDescription: desc('upstream', { upstream: { source: '7', digest: VECTOR_12, merge: 'ab', deferred } }) }]).deferred;
  assert.equal(left(2), 2);
  for (const bad of [0, -1, 1.5, '2', null]) assert.equal(left(bad), 0, JSON.stringify(bad));
  assert.equal(upstreamRecordOf(entries.slice(0, 2)), null, 'no upstream entry');
  for (const bad of [{ source: '0x7', digest: VECTOR_12 }, { source: '07', digest: VECTOR_12 }, { source: '7', digest: '0x12' }, undefined]) {
    assert.equal(upstreamRecordOf([{ dataDescription: desc('upstream', bad ? { upstream: bad } : {}) }]), null, JSON.stringify(bad));
  }
});

test('mergeStatusOf: the container\'s status in the SDK\'s casing; null when it is none', () => {
  const st = mergeStatusOf({
    merge_id: 'ab12', state: 'merging', source_agent_id: '7', task_id: 'task-merge-ab12', started_at: 100, updated_at: 160,
    units: { auto: 3, agent: 2 }, note: 'n',
  });
  assert.deepEqual(st, {
    mergeId: 'ab12', state: 'merging', sourceAgentId: 7n, taskId: 'task-merge-ab12', startedAt: 100, updatedAt: 160,
    units: { auto: 3, agent: 2 }, note: 'n',
  });
  assert.deepEqual(mergeStatusOf({ merge_id: 'x', state: 'failed', reason: 'no', started_at: 1, updated_at: 2 }),
    { mergeId: 'x', state: 'failed', reason: 'no', startedAt: 1, updatedAt: 2 });
  // The units a commit left for the owner: names only.
  assert.deepEqual(mergeStatusOf({ merge_id: 'x', state: 'committed', started_at: 1, updated_at: 2, deferred: ['memory/a.md', 3, '', 'APPEND_SYSTEM.md'] }).deferred,
    ['memory/a.md', 'APPEND_SYSTEM.md']);
  assert.equal(mergeStatusOf({ merge_id: 'x', state: 'committed', started_at: 1, updated_at: 2, deferred: [] }).deferred, undefined);
  assert.equal(mergeStatusOf({ state: 'checking' }), null);
  assert.equal(mergeStatusOf({ merge_id: 'x' }), null);
  assert.equal(mergeStatusOf(null), null);
  assert.equal(mergeStatusOf({ merge_id: 'x', state: 'checking', source_agent_id: 'seven' }).sourceAgentId, undefined);
  assert.equal(mergeEnded('committed') && mergeEnded('nothing-new') && mergeEnded('failed'), true);
  assert.equal(mergeEnded('merging') || mergeEnded('applying'), false);
});

// ── upstreamOf: the chain alone ──

const CLONE = 42n;
const SOURCE = 7n;
const SOURCE_NOW = [h32(1), h32(2)]; // the source's merged roles now → VECTOR_12
// The merged roles the hashes above are; a framework entry with them is not part of a version.
const ROLES = ['APPEND_SYSTEM.md', 'skills/'];
const version = (hashes, framework) => [
  { dataDescription: desc('framework'), dataHash: framework },
  ...hashes.map((h, i) => ({ dataDescription: desc(ROLES[i]), dataHash: h })),
];
const OLDER = upstreamDigest([h32(1)]);

/**
 * An AgentApi over a stub chain. `gate`: 'new' (mergeAllowed), 'old' (it
 * reverts), or null (no CloneGate). `source`: the clone's recorded source.
 * `record`: the clone's upstream entry, or none. `atMint`: the clone's
 * dataHashes at its mint block (MINT_BLOCK, head HEAD), or none: the RPC
 * serves no history.
 */
const HEAD = 1000n;
const MINT_BLOCK = 377n;
let chainIds = 0;
function apiOver({ gate = 'new', source = SOURCE, allowed = true, record, atMint }) {
  const calls = [];
  const cloneEntries = [{ dataDescription: desc('framework'), dataHash: h32(9) }];
  if (record) cloneEntries.push({ dataDescription: desc('upstream', { upstream: record }), dataHash: h32(8) });
  const ctx = {
    // A chain of its own per stub: the mint digest is kept per chain.
    chain: { id: ++chainIds },
    addresses: { agenticID: AGENTIC_ID, cloneGate: gate ? GATE : ZERO },
    publicClient: {
      getBlockNumber: async () => {
        calls.push('getBlockNumber');
        if (!atMint) throw new Error('history not served');
        return HEAD;
      },
      readContract: async ({ address, abi, functionName, args, blockNumber }) => {
        calls.push(functionName);
        if (blockNumber !== undefined) {
          if (!atMint) throw new Error('missing trie node');
          if (functionName === 'ownerOf' && args[0] === CLONE) {
            if (blockNumber < MINT_BLOCK) throw new ExecutionRevertedError({ message: 'execution reverted' });
            return '0x000000000000000000000000000000000000beef';
          }
          if (functionName === 'intelligentDatasOf' && args[0] === CLONE && blockNumber === MINT_BLOCK) {
            return version(atMint, h32(0xa));
          }
          throw new Error(`unstubbed read at ${blockNumber}: ${functionName}(${args})`);
        }
        if (address === GATE) {
          assert.equal(abi, cloneGateAbi);
          if (functionName === 'mergeAllowed') {
            if (gate === 'old') throw new ExecutionRevertedError({ message: 'execution reverted' });
            return [args[0] === CLONE ? source : 0n, args[0] === CLONE && source !== 0n && allowed];
          }
          if (functionName === 'cloneSourceOf') return args[0] === CLONE ? source : 0n;
        }
        if (address === AGENTIC_ID && functionName === 'intelligentDatasOf') {
          if (args[0] === CLONE) return cloneEntries;
          if (args[0] === SOURCE) return version(SOURCE_NOW, h32(0xb));
        }
        throw new Error(`unstubbed read: ${functionName}(${args})`);
      },
    },
  };
  return { api: { id: new AgenticIDClient(ctx) }, calls };
}
const upstreamOf = (o) => AgentApi.prototype.upstreamOf.call(o.api, CLONE);

test('upstreamOf: no CloneGate in the environment — nothing read, nothing known', async () => {
  const o = apiOver({ gate: null });
  assert.deepEqual(await upstreamOf(o), { sourceAgentId: null, mergeAllowed: null, mergedDigest: null, hasUpdate: null, deferred: 0 });
  assert.deepEqual(o.calls, []);
});

test('upstreamOf: not a clone — no source, the gate\'s verdict, no iData read', async () => {
  const o = apiOver({ source: 0n });
  assert.deepEqual(await upstreamOf(o), { sourceAgentId: null, mergeAllowed: false, mergedDigest: null, hasUpdate: null, deferred: 0 });
  assert.deepEqual(o.calls, ['mergeAllowed']);
});

test('upstreamOf: a clone that never merged, with an RPC serving no history — update unknown', async () => {
  assert.deepEqual(await upstreamOf(apiOver({})), {
    sourceAgentId: SOURCE, mergeAllowed: true, sourceDigest: VECTOR_12, mergedDigest: null, hasUpdate: null, deferred: 0,
  });
  // A record inherited from the clone's own source's merges names another agent: never merged from this one.
  const inherited = await upstreamOf(apiOver({ record: { source: '3', digest: VECTOR_12 } }));
  assert.equal(inherited.mergedDigest, null);
  assert.equal(inherited.hasUpdate, null);
});

test('mergedRoleHashes: the merged roles\' entries, in order; other roles and unreadable descriptions left out', () => {
  const entries = [
    { dataDescription: desc('framework'), dataHash: h32(9) },
    { dataDescription: desc('APPEND_SYSTEM.md'), dataHash: h32(1) },
    { dataDescription: desc('upstream'), dataHash: h32(8) },
    { dataDescription: 'not json', dataHash: h32(7) },
    { dataDescription: desc('memory/'), dataHash: h32(2) },
  ];
  assert.deepEqual(mergedRoleHashes(entries), [h32(1), h32(2)]);
  assert.deepEqual([...MERGED_ROLES], ['APPEND_SYSTEM.md', 'skills/', 'memory/', 'memory-public/'], 'sealed merge.TrackedRoles');
});

test('upstreamOf: a source whose framework moved has no newer version; a failed history read is not repeated at once', async () => {
  const o = apiOver({ record: { source: '7', digest: VECTOR_12 } });
  assert.equal((await upstreamOf(o)).hasUpdate, false, 'its framework (0xb) is not part of the version');
  const noHistory = apiOver({});
  await upstreamOf(noHistory);
  await upstreamOf(noHistory);
  assert.equal(noHistory.calls.filter((c) => c === 'getBlockNumber').length, 1, 'tried once, then remembered');
});

test('upstreamOf: a clone that never merged is compared with its iData at its mint', async () => {
  const same = await upstreamOf(apiOver({ atMint: SOURCE_NOW }));
  assert.deepEqual(same, { sourceAgentId: SOURCE, mergeAllowed: true, sourceDigest: VECTOR_12, mergedDigest: null, hasUpdate: false, deferred: 0 });
  const moved = apiOver({ atMint: [h32(1)] });
  assert.equal((await upstreamOf(moved)).hasUpdate, true, 'the source changed since the clone');
  // The mint is found by binary search, and kept: a second read does not search again.
  const searched = moved.calls.filter((c) => c === 'ownerOf').length;
  assert.ok(searched > 0 && searched <= 12, `${searched} ownerOf reads for a head of ${HEAD}`);
  await upstreamOf(moved);
  assert.equal(moved.calls.filter((c) => c === 'ownerOf').length, searched);
});

test('findMintBlock: the earliest block the token exists at', async () => {
  for (const mint of [0n, 1n, 377n, 999n, 1000n]) {
    assert.equal(await findMintBlock(1000n, async (b) => b >= mint), mint);
  }
  await assert.rejects(findMintBlock(1000n, async () => false), /does not exist/);
});

test('upstreamOf: the units the last merge from this source left for the owner', async () => {
  const left = await upstreamOf(apiOver({ record: { source: '7', digest: VECTOR_12, merge: 'ab', deferred: 2 } }));
  assert.deepEqual(left, { sourceAgentId: SOURCE, mergeAllowed: true, sourceDigest: VECTOR_12, mergedDigest: VECTOR_12, hasUpdate: false, deferred: 2 });
  // Left by merges from another source: not this one's.
  const inherited = await upstreamOf(apiOver({ record: { source: '3', digest: VECTOR_12, deferred: 2 } }));
  assert.equal(inherited.deferred, 0);
});

test('upstreamOf: merged and up to date, or a newer version out', async () => {
  const current = await upstreamOf(apiOver({ record: { source: '7', digest: VECTOR_12 } }));
  assert.deepEqual(current, { sourceAgentId: SOURCE, mergeAllowed: true, sourceDigest: VECTOR_12, mergedDigest: VECTOR_12, hasUpdate: false, deferred: 0 });
  const behind = await upstreamOf(apiOver({ record: { source: '7', digest: OLDER }, allowed: false }));
  assert.deepEqual(behind, { sourceAgentId: SOURCE, mergeAllowed: false, sourceDigest: VECTOR_12, mergedDigest: OLDER, hasUpdate: true, deferred: 0 });
});

test('upstreamOf: a gate before 1.2.0 — mergeAllowed reverts, the source comes from cloneSourceOf, the verdict is unknown', async () => {
  const o = apiOver({ gate: 'old', record: { source: '7', digest: OLDER } });
  assert.deepEqual(await upstreamOf(o), { sourceAgentId: SOURCE, mergeAllowed: null, sourceDigest: VECTOR_12, mergedDigest: OLDER, hasUpdate: true, deferred: 0 });
  assert.deepEqual(o.calls.slice(0, 2), ['mergeAllowed', 'cloneSourceOf']);
  const plain = apiOver({ gate: 'old', source: 0n });
  assert.deepEqual(await upstreamOf(plain), { sourceAgentId: null, mergeAllowed: null, mergedDigest: null, hasUpdate: null, deferred: 0 });
});

test('upstreamOf: a read that fails without a revert is an error, not an old gate', async () => {
  const o = apiOver({});
  o.api.id = new AgenticIDClient({
    addresses: { agenticID: AGENTIC_ID, cloneGate: GATE },
    publicClient: { readContract: async () => { throw new Error('fetch failed'); } },
  });
  await assert.rejects(upstreamOf(o), /fetch failed/);
});

// ── the container's routes: signing shape ──

async function sealedStub(handler) {
  const seen = [];
  const srv = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const r = { method: req.method, path: req.url, body, msg: req.headers['x-auth-message'], sig: req.headers['x-auth-signature'], instance: req.headers['x-client-instance'] };
      seen.push(r);
      const [status, out] = handler(r, seen.length);
      res.writeHead(status, { 'content-type': typeof out === 'string' ? 'text/plain' : 'application/json' });
      res.end(typeof out === 'string' ? out : `${JSON.stringify(out)}\n`);
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { base: `http://127.0.0.1:${srv.address().port}`, seen, close: () => { srv.closeAllConnections?.(); srv.close(); } };
}

const ownerStub = () => {
  const stub = {
    ctx: { account: ACCOUNT, walletClient: { signMessage: ({ message }) => ACCOUNT.signMessage({ message }) } },
    id: { getSealId: async () => SEAL },
  };
  stub.signOwner = AgentApi.prototype.signOwner;
  return stub;
};

const STATUS = { merge_id: 'ab12', state: 'checking', started_at: 100, updated_at: 100 };

test('mergeUpstream: POST {} signed over its digest, audience last, instance sent; the first status back', async () => {
  const s = await sealedStub((r, n) => (n === 1 ? [202, STATUS] : [409, { code: 'merge_in_progress', message: 'an upstream merge is running', merge: { ...STATUS, state: 'pulling' } }]));
  try {
    const st = await AgentApi.prototype.mergeUpstream.call(ownerStub(), s.base, CLONE, 'window-A');
    assert.deepEqual(st, { mergeId: 'ab12', state: 'checking', startedAt: 100, updatedAt: 100 });
    const r = s.seen[0];
    assert.equal(r.method, 'POST');
    assert.equal(r.path, '/_seal/merge');
    assert.equal(r.body, '{}');
    assert.equal(r.instance, 'window-A');
    const parts = r.msg.split(':');
    assert.equal(parts[0], '0GSealMerge');
    assert.equal(parts[1], SEAL);
    assert.match(parts[2], /^\d+$/);
    assert.equal(parts[3], createHash('sha256').update('{}', 'utf8').digest('hex'), 'body digest before the audience');
    assert.equal(parts.slice(4).join(':'), s.base, 'audience last and whole');
    assert.equal((await recoverMessageAddress({ message: r.msg, signature: r.sig })).toLowerCase(), ACCOUNT.address.toLowerCase());

    await assert.rejects(
      AgentApi.prototype.mergeUpstream.call(ownerStub(), s.base, CLONE),
      /^Error: mergeUpstream: HTTP 409: \{"code":"merge_in_progress"/,
    );
    assert.equal(s.seen[1].instance, undefined, 'no instance header without one');
  } finally {
    s.close();
  }
});

test('upstreamMergeStatus: GET signed with the read-only grammar; 404 no_merge is null, another 404 an error', async () => {
  const answers = [
    [200, { ...STATUS, state: 'merging', task_id: 'task-merge-ab12', source_agent_id: '7', units: { auto: 1, agent: 2 } }],
    [404, { code: 'no_merge', message: 'no merge has run on this agent\'s container' }],
    [404, '404 page not found'],
    [400, { code: 'unsupported_framework', message: 'upstream merge needs the 0g-harness framework; this agent runs openclaw' }],
  ];
  const s = await sealedStub((r, n) => answers[n - 1]);
  try {
    const st = await AgentApi.prototype.upstreamMergeStatus.call(ownerStub(), s.base, CLONE);
    assert.equal(st.state, 'merging');
    assert.equal(st.taskId, 'task-merge-ab12');
    assert.equal(st.sourceAgentId, 7n);
    const r = s.seen[0];
    assert.equal(r.method, 'GET');
    assert.equal(r.path, '/_seal/merge');
    assert.equal(r.body, '');
    const parts = r.msg.split(':');
    assert.equal(parts[0], '0GSealMerge');
    assert.equal(parts[1], SEAL);
    assert.match(parts[2], /^\d+$/);
    assert.equal(parts.slice(3).join(':'), s.base, 'no digest: the audience follows the timestamp');
    assert.equal((await recoverMessageAddress({ message: r.msg, signature: r.sig })).toLowerCase(), ACCOUNT.address.toLowerCase());

    assert.equal(await AgentApi.prototype.upstreamMergeStatus.call(ownerStub(), s.base, CLONE), null);
    await assert.rejects(AgentApi.prototype.upstreamMergeStatus.call(ownerStub(), s.base, CLONE), /^Error: upstreamMergeStatus: HTTP 404: 404 page not found/);
    await assert.rejects(AgentApi.prototype.upstreamMergeStatus.call(ownerStub(), s.base, CLONE), /^Error: upstreamMergeStatus: HTTP 400: .*unsupported_framework/);
  } finally {
    s.close();
  }
});

// LEGACY(framework-migration): a clone minted on a retired framework has no
// mint digest (its 0g-harness files did not exist at its mint), so a clone
// that never merged shows no update it cannot tell.
test('a clone minted on a retired framework has no mint base', () => {
  const at = (role) => ({ dataDescription: JSON.stringify({ role }) });
  assert.equal(mintedOnRetiredFramework([at('framework'), at('workspace/'), at('openclaw.json')]), true);
  assert.equal(mintedOnRetiredFramework([at('framework'), at('SOUL.md')]), true);
  assert.equal(mintedOnRetiredFramework([at('harness_state.json')]), true);
  assert.equal(mintedOnRetiredFramework([at('framework'), at('persona')]), false);
  assert.equal(mintedOnRetiredFramework([at('framework'), at('APPEND_SYSTEM.md'), at('skills/'), at('memory/')]), false);
});
