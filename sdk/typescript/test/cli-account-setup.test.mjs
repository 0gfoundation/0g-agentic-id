import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { privateKeyToAccount } from 'viem/accounts';
import { accountStandIn } from './standins/account.mjs';

const { accountBehind, signsInToAccount } = await import('../dist/cli/account/setup.js');
const { pageAnswers } = await import('../dist/cli/account/io.js');

const OWNER = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const WALLET = `wallet:${OWNER.address}`;
const EMAIL = 'dao@jie.example';
const CODE = '123457';
const ACCOUNT = {
  accountId: '01a2c05e-7a2a-75d0-9fee-000000000001', keyId: null, serve: true, reason: '', sponsored: false, balanceMicros: 0, leftMicros: 0,
  resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0,
};

const ADDRESS = 'e-mail address [Enter cancels]: ';
const ITS_CODE = 'code [Enter cancels]: ';
const NOTICES = 'an e-mail address for notices about its money [Enter skips]: ';
const NOTICES_CODE = 'code [Enter skips]: ';
const PAGE = 'press Enter when it is done [q cancels]: ';
const WHICH = '1, 2 or 3? [Enter cancels]: ';
const NEW = 'new@jie.example';
const ADD = `there was no 0G account for ${NEW}: one is open now. Add this wallet to it? [y/N]: `;
const CHOICES = `this wallet has no 0G account yet. A 0G account pays in US dollars, by the minute, for sandboxes and for what agents keep.
  1) I have one that I sign in to with an e-mail address: add this wallet to it
  2) I have one that I sign in to with Google or GitHub
  3) I have none: open one with this wallet
`;

/** Asks as `answers` answer; a question that nobody answers ends the test. The broker knows the account as soon as the
 *  wallet is a login of somebody, `p.lateBy` looks later. */
async function behind(answers, p = {}) {
  const acc = await accountStandIn({ logins: { [`email:${EMAIL}`]: 'u-dao' }, ...p.standin });
  const asked = [];
  const lines = [];
  let reads = 0;
  let late = p.lateBy ?? 0;
  const io = {
    ag: {
      async sandboxAccount() {
        reads++;
        if (p.throws) throw p.throws;
        if (p.pageAdds && asked.includes(PAGE)) acc.world.logins.set(WALLET.toLowerCase(), 'u-dao');
        return p.account ?? (acc.userOf(WALLET) && late-- <= 0 ? ACCOUNT : null);
      },
    },
    ask: async (q) => {
      asked.push(q);
      assert.doesNotMatch(q, /\n/, 'a terminal asks on one line');
      if (!answers.length) throw new Error(`nobody answers: ${q}\n${lines.join('')}`);
      return answers.shift();
    },
    say: (t) => lines.push(t),
    wallet: { account: OWNER, signMessage: (m) => OWNER.signMessage(m) },
    accountService: p.accountService ?? (async () => ({ service: { url: acc.at, signinDomain: acc.signinDomain }, chainId: 16602 })),
    openUrl: () => assert.fail('nothing is opened here'),
    pageAnswers: async (url) => { assert.equal(url, 'https://galileo-account.0g.ai'); return p.page ?? true; },
    settleMs: 1,
  };
  try {
    const found = await (p.find ?? ((at) => accountBehind(at, { ask: p.ask ?? true })))(io);
    assert.deepEqual(answers, [], `an answer was not asked for: ${asked.join('|')}`);
    const [before, ...after] = lines.join('').split(CHOICES);
    return { found, asked, choices: after.length, said: before + after.join(''), acc, reads };
  } finally {
    acc.server.close();
  }
}

const times = (t, path) => t.acc.requests().filter((r) => r === `POST ${path}`).length;

test('an account is there: nobody is asked, and the account service is not needed', async () => {
  const t = await behind([], { standin: { logins: { [WALLET]: 'u-dao' } }, accountService: () => assert.fail('looked up') });
  assert.deepEqual(t.found, { kind: 'account', account: ACCOUNT });
});

test('no account, and nobody is to be asked: none', async () => {
  const t = await behind([], { ask: false });
  assert.deepEqual([t.found, t.said, t.acc.requests()], [{ kind: 'none' }, '', []]);
});

test('the attestor or the broker does not say: unreadable, without a question', async () => {
  const t = await behind([], { throws: new Error('404') });
  assert.deepEqual([t.found, t.said], [{ kind: 'unreadable' }, '']);
});

test('the question: what cannot be taken back comes last, and Enter does nothing', async () => {
  const t = await behind(['']);
  assert.deepEqual([t.found, t.acc.requests()], [{ kind: 'none' }, []]);
  assert.deepEqual([t.choices, t.asked, t.said], [1, [WHICH], '']);
});

test('another answer than 1, 2 or 3 is asked again', async () => {
  const t = await behind(['yes', '']);
  assert.deepEqual([t.choices, t.asked, t.said], [1, [WHICH, WHICH], 'answer 1, 2 or 3\n']);
});

test('a network without a 0G account service: said, and nothing is asked', async () => {
  const t = await behind([], { accountService: async () => { throw new Error('no 0G account service is known for this network'); } });
  assert.deepEqual(t.found, { kind: 'none' });
  assert.equal(t.said, 'this wallet has no 0G account yet, and no 0G account service is known for this network\n');
});

test('an account with an e-mail address: a code, and this wallet is a login of that account', async () => {
  const t = await behind(['1', EMAIL, CODE]);
  assert.equal(t.found.kind, 'account');
  assert.equal(t.acc.userOf(WALLET), 'u-dao');
  assert.deepEqual(t.asked.slice(1), [ADDRESS, ITS_CODE]);
  assert.equal(t.said, `a code is on its way to ${EMAIL}\n`);
  assert.equal(t.acc.world.sessions.get(t.found.session), 'u-dao', 'the sign-in goes on to whoever adds the money');
  assert.equal(times(t, '/v1/auth/wallet/verify'), 0, 'the wallet does not sign in by itself: that opened an account of its own');
});

test('an address without an account, a slip or the one of a Google account: the wallet is added on a yes only', async () => {
  const yes = await behind(['1', NEW, CODE, 'y']);
  assert.equal(yes.found.kind, 'account');
  assert.deepEqual(yes.asked, [WHICH, ADDRESS, ITS_CODE, ADD]);
  assert.equal(yes.acc.userOf(WALLET), yes.acc.userOf(`email:${NEW}`));
  for (const answer of ['', 'n']) {
    const no = await behind(['1', NEW, CODE, answer, '']);
    assert.deepEqual([no.found, no.acc.userOf(WALLET), times(no, '/v1/me/logins')], [{ kind: 'none' }, null, 0]);
    assert.deepEqual(no.asked.slice(3), [ADD, WHICH], 'the wallet is free, and the choices stand again');
  }
  const right = await behind(['1', NEW, CODE, '', '1', EMAIL, CODE]);
  assert.equal(right.acc.userOf(WALLET), 'u-dao');
  const google = await behind(['2', '', NEW, CODE, '', '']);
  assert.deepEqual([google.found, google.acc.userOf(WALLET), google.asked.at(-1)], [{ kind: 'none' }, null, WHICH]);
});

test('a wrong code costs a try: the right one goes on, three wrong ones end it', async () => {
  const right = await behind(['1', EMAIL, '000000', '000001', CODE]);
  assert.equal(right.found.kind, 'account');
  assert.match(right.said, /that code is not right \(2 tries left\)\nthat code is not right \(1 try left\)\n$/);
  const wrong = await behind(['1', EMAIL, '000000', '000001', '000002']);
  assert.deepEqual([wrong.found, wrong.acc.userOf(WALLET)], [{ kind: 'none' }, null]);
  assert.match(wrong.said, /\(1 try left\)\nthat code is not right\n$/);
});

test('no answer while the code is checked costs no try', async () => {
  const dead = (method, path, n) => (path === '/v1/auth/email/verify' && n <= 3 ? (n === 2 ? { status: 503, code: 'unavailable' } : 'dead') : undefined);
  const t = await behind(['1', EMAIL, CODE, CODE, CODE, '000000', CODE], { standin: { logins: { [`email:${EMAIL}`]: 'u-dao' }, refuse: dead } });
  assert.equal(t.found.kind, 'account');
  assert.equal(t.said.split('the 0G account service did not answer: type the code again\n').length - 1, 3, t.said);
  assert.match(t.said, /that code is not right \(2 tries left\)\n$/);
});

test('too many codes, a login that may not come in: said, and it ends', async () => {
  for (const [path, status, code, says] of [
    ['/v1/auth/email/start', 429, 'rate_limited', 'too many codes for now: try again in a few minutes\n'],
    ['/v1/auth/email/verify', 429, 'locked_out', 'too many codes for now: try again in a few minutes\n'],
    ['/v1/auth/email/verify', 403, 'not_allowed', 'that login may not sign in here\n'],
  ]) {
    const refuse = (method, at) => (at === path ? { status, code, message: 'that login may not sign in here' } : undefined);
    const t = await behind(['1', EMAIL, ...(path.endsWith('verify') ? [CODE] : [])], { standin: { refuse } });
    assert.deepEqual(t.found, { kind: 'none' }, code);
    assert.ok(t.said.endsWith(says), `${code}: ${t.said}`);
  }
});

test('the code could not be sent: the reason, and the address is asked again', async () => {
  const refuse = (method, path, n) => (path === '/v1/auth/email/start' && n === 1 ? 'dead' : undefined);
  const t = await behind(['1', EMAIL, EMAIL, CODE], { standin: { logins: { [`email:${EMAIL}`]: 'u-dao' }, refuse } });
  assert.equal(t.found.kind, 'account');
  assert.match(t.said, /^the 0G account service did not answer\na code is on its way/);
});

test('a wallet that somebody else signs in with is not moved', async () => {
  const t = await behind(['1', EMAIL, CODE], { standin: { logins: { [`email:${EMAIL}`]: 'u-dao', [WALLET]: 'u-else' } }, lateBy: 1 });
  assert.deepEqual([t.found, t.acc.userOf(WALLET)], [{ kind: 'none' }, 'u-else']);
  assert.match(t.said, /this wallet signs in to another 0G account already; a wallet can be in one only\n$/);
});

test('the answer to the binding is lost: it is sent once more, with a new text', async () => {
  const refuse = (method, path, n) => (path === '/v1/me/logins' && n === 1 ? 'dead' : undefined);
  const t = await behind(['1', EMAIL, CODE], { standin: { logins: { [`email:${EMAIL}`]: 'u-dao' }, refuse } });
  assert.equal(t.found.kind, 'account');
  const sent = t.acc.seen().filter((r) => r.path === '/v1/me/logins').map((r) => JSON.parse(r.raw).message);
  assert.equal(new Set(sent).size, 2);
});

test('an address needs an @, wherever it is asked for', async () => {
  const own = await behind(['1', 'dao.jie.example', EMAIL, CODE]);
  assert.equal(own.found.kind, 'account');
  assert.match(own.said, /^an e-mail address has an @ in it — try again\n/);
  assert.equal(times(own, '/v1/auth/email/start'), 1, 'the one without an @ was not sent');
  const notices = await behind(['3', 'dao.jie.example', 'new@jie.example', CODE]);
  assert.equal(notices.acc.userOf('email:new@jie.example'), notices.acc.userOf(WALLET));
  assert.match(notices.said, /an e-mail address has an @ in it — try again\n/);
});

test('Google or GitHub, and the web page does not answer: said, and the question stands again', async () => {
  const t = await behind(['2', '1', EMAIL, CODE], { page: false });
  assert.equal(t.found.kind, 'account');
  assert.match(t.said, /^https:\/\/galileo-account\.0g\.ai does not answer now\. An account that has an e-mail address too can take this wallet with 1\.\n/);
  assert.deepEqual([t.choices, t.asked.filter((q) => q === WHICH).length], [1, 2]);
});

test('Google or GitHub: an e-mail address is added on the page, and the wallet comes in with it', async () => {
  const t = await behind(['2', '', EMAIL, CODE]);
  assert.equal(t.found.kind, 'account');
  assert.equal(t.said, `open https://galileo-account.0g.ai, sign in as you always do and add an e-mail address under "Logins", then come back\na code is on its way to ${EMAIL}\n`);
  assert.deepEqual(t.asked.slice(1), [PAGE, ADDRESS, ITS_CODE]);
});

test('Google or GitHub: whoever could add the wallet on the page is done', async () => {
  const t = await behind(['2', ''], { pageAdds: true });
  assert.equal(t.found.kind, 'account');
  assert.deepEqual(t.asked.slice(1), [PAGE]);
});

test('Google or GitHub: q at the page ends it', async () => {
  const t = await behind(['2', 'q']);
  assert.deepEqual([t.found, t.acc.requests()], [{ kind: 'none' }, []]);
});

test('no account: one is opened with this wallet, and an address for notices is its own', async () => {
  const t = await behind(['3', 'new@jie.example', '000000', CODE]);
  assert.equal(t.found.kind, 'account');
  assert.deepEqual(t.asked.slice(1), [NOTICES, NOTICES_CODE, NOTICES_CODE]);
  assert.equal(t.said, `opening a 0G account for ${OWNER.address.slice(0, 6)}…${OWNER.address.slice(-4)}\na code is on its way to new@jie.example\nthat code is not right (2 tries left)\n`);
  assert.equal(t.acc.userOf('email:new@jie.example'), t.acc.userOf(WALLET));
  assert.equal(t.acc.world.sessions.get(t.found.session), t.acc.userOf(WALLET));
});

test('whatever happens to the address for notices, the account stays', async () => {
  const skipped = await behind(['3', '']);
  assert.equal(skipped.found.kind, 'account');
  assert.equal(times(skipped, '/v1/me/logins/email/start'), 0);
  const taken = await behind(['3', EMAIL, CODE]);
  assert.deepEqual([taken.found.kind, taken.acc.userOf(`email:${EMAIL}`)], ['account', 'u-dao']);
  assert.match(taken.said, /that address has a 0G account of its own; this wallet's new one goes without it\n$/);
  const many = await behind(['3', 'new@jie.example'], { standin: { refuse: (m, path) => (path === '/v1/me/logins/email/start' ? { status: 429, code: 'rate_limited' } : undefined) } });
  assert.equal(many.found.kind, 'account');
  assert.match(many.said, /too many codes for now: try again in a few minutes\n$/);
});

test('an account that could not be opened: the reason, and none', async () => {
  const t = await behind(['3'], { standin: { refuse: (m, path) => (path === '/v1/auth/wallet/verify' ? { status: 403, code: 'login_disabled', message: 'that kind of login is off' } : undefined) } });
  assert.deepEqual(t.found, { kind: 'none' });
  assert.match(t.said, /that kind of login is off — no account was opened\n$/);
});

test('the broker sees the account a moment later; when it does not, that is said', async () => {
  const later = await behind(['1', EMAIL, CODE], { lateBy: 1 });
  assert.deepEqual([later.found.kind, later.reads], ['account', 3]);
  const never = await behind(['1', EMAIL, CODE], { lateBy: 9 });
  assert.deepEqual([never.found, never.reads], [{ kind: 'none' }, 3]);
  assert.match(never.said, /the account is there, but the sandbox broker does not see it yet: try again in a minute\n$/);
});

test('a web page answers when its server does: a login page too, an error of the server not', async () => {
  let status = 200;
  const server = createServer((req, res) => { if (status) res.writeHead(status, { location: 'http://127.0.0.1:1/' }).end('page'); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const at = `http://127.0.0.1:${server.address().port}`;
  const answers = [];
  for (status of [200, 302, 403, 404, 500, 503]) answers.push(await pageAnswers(at));
  status = 0;
  answers.push(await pageAnswers(at, 50));
  server.closeAllConnections();
  server.close();
  assert.deepEqual([...answers, await pageAnswers(at)], [true, true, true, true, false, false, false, false]);
});

test('before a wallet signs in: is there an account that it signs in to?', async () => {
  const find = (io) => signsInToAccount(io);
  const there = { standin: { logins: { [WALLET]: 'u-dao' } } };
  for (const [answers, p, found] of [
    [[], there, 'yes'],
    [[], { account: { ...ACCOUNT, keyId: 'key-7' } }, 'unsure'],
    [[], { throws: new Error('404') }, 'unsure'],
    [[''], {}, null],
    [['3', ''], {}, 'yes'],
  ]) {
    const t = await behind(answers, { ...p, find });
    assert.equal(t.found, found, JSON.stringify([answers, p.account?.keyId]));
  }
});
