import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { RowWatch } from '../dist/RowWatch.js';

async function attestor({ stamps = true, holds = true, stampOf = (n) => `0${n}` } = {}) {
  const w = { version: 1, asked: [], answers: [], down: false };
  const waiting = new Set();
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    w.asked.push({ at: Date.now(), wait: url.searchParams.get('wait'), seen: url.searchParams.get('seen') });
    const answer = () => {
      waiting.delete(answer);
      w.answers.push(Date.now());
      if (w.down) { res.writeHead(500); return res.end('down'); }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ phase: `v${w.version}`, ...(stamps ? { stamp: stampOf(w.version) } : {}) }));
    };
    if (!holds || w.down || url.searchParams.get('seen') !== stampOf(w.version) || !url.searchParams.has('wait')) return answer();
    waiting.add(answer);
    setTimeout(() => { if (waiting.has(answer)) answer(); }, Number(url.searchParams.get('wait')) * 1000).unref();
    return undefined;
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  w.url = `http://127.0.0.1:${server.address().port}/deployment/0x42`;
  w.moves = () => { w.version += 1; for (const answer of [...waiting]) answer(); };
  w.close = () => { server.closeAllConnections?.(); server.close(); };
  return w;
}
const later = (ms, f) => setTimeout(f, ms);

test('a server that stamps its answers is asked once and answers when the agent moves on', async () => {
  const w = await attestor();
  try {
    const watch = new RowWatch(w.url, 1_000);
    const began = Date.now();
    assert.equal((await watch.look()).phase, 'v1');
    later(600, w.moves);
    assert.equal((await watch.look()).phase, 'v2');
    const took = Date.now() - began;
    assert.ok(took >= 590 && took < 950, `${took} ms`);
    assert.deepEqual(w.asked.map((x) => [x.wait, x.seen]), [[null, null], ['20', '01']]);
  } finally { w.close(); }
});

test('a server that stamps nothing is asked every second, in the words it knows', async () => {
  const w = await attestor({ stamps: false });
  try {
    const watch = new RowWatch(w.url, 300);
    await watch.look();
    await watch.look();
    await watch.look();
    assert.deepEqual(w.asked.map((x) => [x.wait, x.seen]), [[null, null], [null, null], [null, null]]);
    const gaps = w.asked.slice(1).map((x, i) => x.at - w.asked[i].at);
    assert.ok(gaps.every((g) => g >= 240 && g < 600), gaps.join(' '));
  } finally { w.close(); }
});

test('a server that stamps but does not wait is asked at once after a change, else at the old pace', async () => {
  const w = await attestor({ holds: false });
  try {
    const watch = new RowWatch(w.url, 700);
    await watch.look();
    await watch.look();
    await watch.look();
    w.moves();
    await watch.look();
    await watch.look();
    const gaps = w.asked.slice(1).map((x, i) => x.at - w.asked[i].at);
    const [first, same, still, moved] = gaps;
    assert.ok([first, moved].every((g) => g >= 140 && g < 600), gaps.join(' '));
    assert.ok([same, still].every((g) => g >= 640 && g < 1_100), gaps.join(' '));
  } finally { w.close(); }
});

test('it waits no longer than the caller has time for', async () => {
  const w = await attestor();
  try {
    const watch = new RowWatch(w.url, 1_000);
    const deadline = Date.now() + 1_500;
    await watch.look({ deadline });
    assert.equal((await watch.look({ deadline })).phase, 'v1');
    assert.equal(w.asked[1].wait, '2');
    assert.ok(Date.now() < deadline + 1_200);
  } finally { w.close(); }
});

test('a caller who gives up is let go at once, in a held question and between two', async () => {
  const w = await attestor();
  try {
    const watch = new RowWatch(w.url, 60_000);
    await watch.look();
    const held = new AbortController();
    later(150, () => held.abort());
    const began = Date.now();
    assert.equal(await watch.look({ signal: held.signal }), null);
    assert.ok(Date.now() - began < 500, `${Date.now() - began} ms`);
    w.down = true;
    await watch.look();
    const between = new AbortController();
    later(150, () => between.abort());
    const again = Date.now();
    assert.equal(await watch.look({ signal: between.signal }), null);
    assert.ok(Date.now() - again < 500, `${Date.now() - again} ms`);
    assert.equal(await watch.look({ signal: AbortSignal.abort() }), null);
  } finally { w.close(); }
});

test('a failed answer is no row, and the next question keeps the old pace', async () => {
  const w = await attestor();
  try {
    const watch = new RowWatch(w.url, 400);
    await watch.look();
    w.down = true;
    assert.equal(await watch.look(), null);
    w.down = false;
    w.moves();
    assert.equal((await watch.look()).phase, 'v2');
    assert.ok(w.asked[2].at - w.asked[1].at >= 390, `${w.asked[2].at - w.asked[1].at} ms`);
  } finally { w.close(); }
});

test('a stamp that is no stamp never gets into a question', async () => {
  const w = await attestor({ stampOf: () => '1&wait=0' });
  try {
    const watch = new RowWatch(w.url, 200);
    await watch.look();
    await watch.look();
    assert.deepEqual(w.asked.map((x) => [x.wait, x.seen]), [[null, null], [null, null]]);
  } finally { w.close(); }
});
