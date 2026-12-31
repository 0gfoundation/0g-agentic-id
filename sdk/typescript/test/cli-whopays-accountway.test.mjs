import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.XDG_CONFIG_HOME ??= mkdtempSync(join(tmpdir(), 'whopays-way-xdg'));

const { readWhoPays, ensureAccountPermission } = await import('../dist/cli/payFrom.js');

test('the reads stand on the screen within their limit, whatever does not answer', async () => {
  const late = new Promise((r) => setTimeout(() => r({ accountId: 'late', serve: true, reason: '', sponsored: false, balanceMicros: 1, leftMicros: 1, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 }), 400));
  const reads = await readWhoPays({
    sandboxOffer: async () => ({ hourlyMicros: 83000, stoppedHourlyMicros: 3000 }),
    sandboxAccount: () => late,
    nativeBalance: async () => 1n,
    agent: { estimateCosts: async () => ({ costPerMinWei: 1n }) },
    depositBalance: async () => 2n,
  }, null, 50);
  assert.equal(reads.account, 'unreadable', 'the one that did not answer says so');
  assert.equal(reads.hourlyMicros, 83000);
  assert.equal(reads.walletWei, 1n);
});

test('reads that all answer are all read, and nothing of them keeps the program open', async () => {
  const timers = () => process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
  const before = timers();
  const reads = await readWhoPays({
    sandboxOffer: async () => ({ hourlyMicros: 83000, stoppedHourlyMicros: null }),
    sandboxAccount: async () => ({ accountId: 'a', serve: true, reason: '', sponsored: false, balanceMicros: 1, leftMicros: 1, resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0 }),
    nativeBalance: async () => 3n,
    agent: { estimateCosts: async () => ({ costPerMinWei: 1000000000000000n }) },
    depositBalance: async () => 4n,
  }, 'deposit', 60_000);
  assert.equal(timers(), before);
  assert.equal(reads.account.serve, true);
  assert.equal(reads.perHourWei, 60000000000000000n);
  assert.equal(reads.depositWei, 4n);
  assert.equal(reads.lastPayFrom, 'deposit');
});

const grantIo = (refuseWith) => {
  const asked = [];
  const lines = [];
  let refusals = 0;
  return {
    asked: () => asked,
    lines: () => lines,
    io: {
      ag: {
        sandboxGrant: {
          status: async () => ({ grantee: 'g', grant: null }),
          allow: async () => { if (refuseWith && refusals++ === 0) throw refuseWith; },
        },
      },
      ask: async (q) => { asked.push(q); return asked.length === 1 ? '5' : '6'; },
      say: (t) => lines.push(t),
      nowSec: 1_000,
    },
  };
};

test('a permission error that is not about the days is thrown, not asked again', async () => {
  const t = grantIo(new Error('the attestor refused the grant'));
  await assert.rejects(() => ensureAccountPermission(t.io, 'create'), /the attestor refused the grant/);
  assert.equal(t.asked().length, 1, 'the days were asked once');
});

test('a day out of range is asked again until it passes', async () => {
  const t = grantIo(null);
  t.io.ask = async (q) => { t.asked().push(q); return t.asked().length === 1 ? '400' : '5'; };
  assert.equal(await ensureAccountPermission(t.io, 'create'), true);
  assert.equal(t.asked().length, 2);
});

test('Enter at the days cancels the permission', async () => {
  const t = grantIo(null);
  t.io.ask = async (q) => { t.asked().push(q); return ''; };
  assert.equal(await ensureAccountPermission(t.io, 'create'), false);
});

test('unknown_key goes to the account question, and a made account lets the days be asked again', async () => {
  const t = grantIo(Object.assign(new Error('refused'), { reason: 'unknown_key' }));
  const askedBehind = [];
  t.io.unknownKey = async () => { askedBehind.push(1); return true; };
  t.io.ask = async (q) => { t.asked().push(q); return t.asked().length === 1 ? '5' : '6'; };
  assert.equal(await ensureAccountPermission(t.io, 'create'), true);
  assert.deepEqual(askedBehind, [1]);
  assert.deepEqual(t.asked(), ['for how many days? (1–366) [Enter cancels]: ', 'for how many days? (1–366) [Enter cancels]: ']);
});

test('unknown_key that ends without an account cancels', async () => {
  const t = grantIo(Object.assign(new Error('refused'), { reason: 'unknown_key' }));
  t.io.unknownKey = async () => false;
  t.io.ask = async (q) => { t.asked().push(q); return '5'; };
  assert.equal(await ensureAccountPermission(t.io, 'create'), false);
  assert.equal(t.asked().length, 1);
});
