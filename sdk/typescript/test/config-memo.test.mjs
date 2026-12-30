import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { buildCtx } from '../dist/context.js';

test('a /config read that failed is asked again; one that answered is kept', async () => {
  const answers = [[503, '{}'], [200, '{"chain_id":16602}'], [200, '{"chain_id":1}']];
  let asked = 0;
  const server = createServer((_req, res) => {
    const [status, body] = answers[asked++];
    res.writeHead(status, { 'content-type': 'application/json' }).end(body);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ctx = buildCtx({ attestorUrl: `http://127.0.0.1:${server.address().port}` });
    assert.deepEqual(await Promise.all([ctx.attestorConfig(), ctx.attestorConfig()]), [null, null]);
    assert.equal(asked, 1, 'callers at the same time share one read');
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 16602 });
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 16602 });
    assert.equal(asked, 2);
  } finally {
    server.close();
  }
});

test('a fresh /config that fails leaves the one read before to everybody else', async () => {
  const answers = [[200, '{"chain_id":16602}'], [503, '{}'], [200, '{"chain_id":1}']];
  let asked = 0;
  const server = createServer((_req, res) => {
    const [status, body] = answers[asked++];
    setTimeout(() => res.writeHead(status, { 'content-type': 'application/json' }).end(body), 40);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ctx = buildCtx({ attestorUrl: `http://127.0.0.1:${server.address().port}` });
    await ctx.attestorConfig();
    const fresh = ctx.attestorConfig({ fresh: true });
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 16602 }, 'not held up by the fresh read');
    assert.equal(await fresh, null);
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 16602 });
    assert.deepEqual(await ctx.attestorConfig({ fresh: true }), { chain_id: 1 });
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 1 });
    assert.equal(asked, 3);
  } finally {
    server.close();
  }
});

test('a read begun before the config was forgotten does not bring it back', async () => {
  const answers = [[200, '{"chain_id":16602}', 120], [200, '{"chain_id":1}', 10]];
  let asked = 0;
  const server = createServer((_req, res) => {
    const [status, body, after] = answers[asked++];
    setTimeout(() => res.writeHead(status, { 'content-type': 'application/json' }).end(body), after);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ctx = buildCtx({ attestorUrl: `http://127.0.0.1:${server.address().port}` });
    const old = ctx.attestorConfig();
    ctx.forgetConfig();
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 1 });
    assert.deepEqual(await old, { chain_id: 16602 });
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 1 });
  } finally {
    server.close();
  }
});

test('who must be sure is not given an earlier /config once a read has failed', async () => {
  const answers = [[200, '{"chain_id":16602}'], [503, '{}'], [503, '{}'], [200, '{"chain_id":1}']];
  let asked = 0;
  const server = createServer((_req, res) => {
    const [status, body] = answers[asked++];
    setTimeout(() => res.writeHead(status, { 'content-type': 'application/json' }).end(body), 40);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ctx = buildCtx({ attestorUrl: `http://127.0.0.1:${server.address().port}` });
    await ctx.attestorConfig();
    assert.deepEqual(await ctx.attestorConfig({ sure: true }), { chain_id: 16602 });
    assert.equal(asked, 1, 'a read that answered is enough');
    const fresh = ctx.attestorConfig({ fresh: true });
    assert.equal(await ctx.attestorConfig({ sure: true }), null, 'the fresh read under way is waited for, and asked once more');
    assert.equal(await fresh, null);
    assert.equal(asked, 3);
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 16602 });
    assert.deepEqual(await ctx.attestorConfig({ sure: true }), { chain_id: 1 });
    assert.deepEqual(await ctx.attestorConfig(), { chain_id: 1 });
    assert.equal(asked, 4);
  } finally {
    server.close();
  }
});
