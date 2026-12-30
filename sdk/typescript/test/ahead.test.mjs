import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Ahead, aheadOf } from '../dist/Ahead.js';

const asker = (answer = () => 'answer') => {
  const ask = async () => { ask.times += 1; return answer(ask.times); };
  ask.times = 0;
  return ask;
};

test('what was asked early is handed out as often as it was begun, then asked anew', async () => {
  const ahead = new Ahead();
  const ask = asker((n) => `answer ${n}`);
  const read = () => ahead.read('row', ask);
  ahead.begin([read, read]);
  assert.equal(ask.times, 1, 'the same question goes out once');
  assert.deepEqual([await read(), await read()], ['answer 1', 'answer 1']);
  assert.equal(await read(), 'answer 2');
  assert.equal(await read(), 'answer 3');
});

test('a question nobody began is asked as it always was', async () => {
  const ahead = new Ahead();
  const ask = asker();
  ahead.begin([() => ahead.read('row', asker())]);
  await ahead.read('settings', ask);
  await ahead.read('settings', ask);
  assert.equal(ask.times, 2);
});

test('an early answer that failed is asked again, and its failure is nobody\'s crash', async () => {
  const ahead = new Ahead();
  const ask = asker((n) => { if (n === 1) throw new Error('down'); return 'up'; });
  const crashes = [];
  const note = (e) => crashes.push(e);
  process.on('unhandledRejection', note);
  ahead.begin([() => ahead.read('row', ask)]);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(await ahead.read('row', ask), 'up');
  process.off('unhandledRejection', note);
  assert.deepEqual(crashes, []);
});

test('an early answer stands for five seconds', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  const ahead = new Ahead();
  const ask = asker((n) => n);
  const read = () => ahead.read('row', ask);
  ahead.begin([read, read]);
  t.mock.timers.tick(4_999);
  assert.equal(await read(), 1);
  t.mock.timers.tick(1);
  assert.equal(await read(), 2);
});

test('nothing asked before a write is handed out after it, nor after the next begin', async () => {
  const ahead = new Ahead();
  const ask = asker((n) => n);
  const read = () => ahead.read('row', ask);
  ahead.begin([read, read]);
  ahead.forget();
  assert.equal(await read(), 2);
  ahead.begin([read, read]);
  ahead.begin([() => ahead.read('other', asker())]);
  assert.equal(await read(), 4);
});

test('a read that cannot even be asked stops neither the others nor the caller', async () => {
  const ahead = new Ahead();
  const ask = asker();
  ahead.begin([() => { throw new Error('no wallet'); }, () => ahead.read('row', ask)]);
  await ahead.read('row', ask);
  assert.equal(ask.times, 1);
});

test('one context has one of them, a bare one too', () => {
  const ctx = {};
  assert.equal(aheadOf(ctx), aheadOf(ctx));
  assert.notEqual(aheadOf(ctx), aheadOf({}));
});

test('who answers is told whether it is asked early', async () => {
  const ahead = new Ahead();
  const told = [];
  const ask = async (isEarly) => { told.push(isEarly); if (isEarly) throw new Error('too early to say'); return 'said'; };
  ahead.begin([() => ahead.read('acks', ask)]);
  assert.equal(await ahead.read('acks', ask), 'said');
  assert.equal(await ahead.read('acks', ask), 'said');
  assert.deepEqual(told, [true, false, false]);
});
