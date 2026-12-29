import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { recoverMessageAddress, sha256, stringToBytes } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/sandbox-account-xdg';

const { AgentDNA, SandboxSellerError } = await import('../dist/index.js');

const OWNER = privateKeyToAccount('0x' + '3c'.repeat(32));
const BROKER_SIGNER = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
const PROVIDER = '0x' + '77'.repeat(20);

async function attestor(status, answer, signer = BROKER_SIGNER) {
  const asked = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const json = (code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(typeof o === 'string' ? o : JSON.stringify(o)); };
      if (req.url === '/config') {
        return json(200, { sandbox_provider_addr: PROVIDER, sandbox_broker: { app_id: 'broker', url: 'https://broker.test', signer } });
      }
      asked.push({ route: `${req.method} ${req.url}`, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      return json(status, answer);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  server.unref();
  const signed = [];
  const walletClient = { account: OWNER, signMessage: ({ message }) => { signed.push(message); return OWNER.signMessage({ message }); } };
  const ag = new AgentDNA({
    attestorUrl: `http://127.0.0.1:${server.address().port}`,
    addresses: { agenticID: '0x' + '01'.repeat(20), teeDataVerifier: '0x' + '02'.repeat(20), verifiedFeedback: '0x' + '03'.repeat(20) },
    account: OWNER,
    walletClient,
  });
  return { ag, asked, signed, close: () => server.close() };
}

const STANDS = {
  account_id: '01a2', key_id: 'key-7', serve: false, reason: 'no_funds', sponsored: true, resets_at: 1798761600,
  balance_micros: -12, left_micros: 0, running_hourly_micros: 82860,
  spent: { today_micros: 5, month_micros: 7 }, open_orders: 1, sandboxes: [],
};

test('a wallet asks the broker which account stands behind it, signed for this one question', async (t) => {
  const a = await attestor(200, STANDS);
  t.after(a.close);
  assert.deepEqual(await a.ag.sandboxAccount(), {
    accountId: '01a2', keyId: 'key-7', serve: false, reason: 'no_funds', sponsored: true, balanceMicros: -12, leftMicros: 0,
    resetsAt: 1798761600, runningHourlyMicros: 82860, spentTodayMicros: 5, spentMonthMicros: 7,
  });
  assert.equal(a.asked.length, 1);
  assert.equal(a.asked[0].route, 'POST /sandbox-account');
  assert.deepEqual(Object.keys(a.asked[0].body), ['sandbox_envelope']);
  const envelope = a.asked[0].body.sandbox_envelope;
  const message = Buffer.from(envelope.signed_message_b64, 'base64').toString('utf8');
  assert.deepEqual(a.signed, [message]);
  assert.equal(await recoverMessageAddress({ message, signature: envelope.wallet_signature }), OWNER.address);
  assert.equal(envelope.wallet_address, OWNER.address);
  const { nonce, expires_at, ...said } = JSON.parse(message);
  assert.deepEqual(said, { action: 'GET:/v1/account', body_sha256: sha256(stringToBytes('')), payload: {}, provider: BROKER_SIGNER, resource_id: '' });
  assert.ok(nonce.length >= 16);
  assert.ok(expires_at - Date.now() / 1000 <= 181);
});

test('a wallet that the account\'s user signs in with is no key', async (t) => {
  for (const key_id of ['', undefined]) {
    const a = await attestor(200, { ...STANDS, key_id });
    t.after(a.close);
    assert.equal((await a.ag.sandboxAccount()).keyId, null);
  }
});

test('every question is signed anew: the broker takes a message once', async (t) => {
  const a = await attestor(200, STANDS);
  t.after(a.close);
  await a.ag.sandboxAccount();
  await a.ag.sandboxAccount();
  assert.equal(new Set(a.signed).size, 2);
});

test('a wallet without a 0G account is told so by null, and by nothing else', async (t) => {
  const none = await attestor(403, { error: 'unknown_key' });
  t.after(none.close);
  assert.equal(await none.ag.sandboxAccount(), null);

  for (const [status, answer, says] of [
    [403, { error: 'key_not_usable' }, /HTTP 403.*key_not_usable/],
    [503, { error: 'account_unavailable' }, /HTTP 503.*account_unavailable/],
    [429, { error: 'busy' }, /HTTP 429/],
    [404, '', /HTTP 404/],
    [200, 'not json', /HTTP 200/],
    [200, { account_id: '01a2' }, /HTTP 200/],
    [200, { error: 'unknown_key' }, /HTTP 200/],
    [503, { error: 'unknown_key' }, /HTTP 503/],
  ]) {
    const a = await attestor(status, answer);
    await assert.rejects(a.ag.sandboxAccount(), says, JSON.stringify(answer));
    a.close();
  }
});

test('a broker that nobody reaches has its own error, and nothing is signed when none can be named', async (t) => {
  const away = await attestor(503, { error: { code: 'sandbox_broker_unavailable', message: 'the sandbox broker is not available' } });
  t.after(away.close);
  await assert.rejects(away.ag.sandboxAccount(), (e) => e instanceof SandboxSellerError && e.code === 'sandbox_broker_unavailable');

  const nameless = await attestor(200, STANDS, null);
  t.after(nameless.close);
  await assert.rejects(nameless.ag.sandboxAccount(), (e) => e instanceof SandboxSellerError);
  assert.equal(nameless.signed.length, 0);
  assert.equal(nameless.asked.length, 0);
});

test('what a wallet may not see, or an older broker does not say, is null and not nought', async (t) => {
  const a = await attestor(200, { account_id: '01a2', serve: true, reason: '', left_micros: null, resets_at: 0 });
  t.after(a.close);
  assert.deepEqual(await a.ag.sandboxAccount(), {
    accountId: '01a2', keyId: null, serve: true, reason: '', sponsored: false, balanceMicros: null, leftMicros: null,
    resetsAt: null, runningHourlyMicros: 0, spentTodayMicros: 0, spentMonthMicros: 0,
  });
});
