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
