import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { getAddress, recoverMessageAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegation-signer-xdg';

const { checkDelegation, parseDelegationRecord } = await import('../dist/index.js');
const { createSessionLogin } = await import('../dist/browser.js');
const { AgentDNA } = await import('../dist/index.js');

const OWNER = privateKeyToAccount('0x' + 'ab'.repeat(32));
const DOMAIN = { chainId: 16602, contract: '0x' + 'aa'.repeat(20) };
const SEAL = '0x' + '7d'.repeat(32);
const AGENT_SEAL = '0x' + '03'.repeat(20);
const ADDRESSES = {
  agenticID: DOMAIN.contract,
  teeDataVerifier: '0x' + '01'.repeat(20),
  verifiedFeedback: '0x' + '02'.repeat(20),
};
const now = Math.floor(Date.now() / 1000);

async function login() {
  return createSessionLogin({
    provider: {
      async request(args) {
        if (args.method === 'eth_requestAccounts') return [OWNER.address];
        const typed = JSON.parse(args.params[1]);
        return OWNER.signTypedData({ domain: typed.domain, types: typed.types, primaryType: typed.primaryType, message: typed.message });
      },
    },
    domain: DOMAIN,
    now,
  });
}

/** Attestor double that verifies a delegated request exactly like PR 2 will:
 * the holder signed the X-Auth message, the record + owner signature ride the
 * base64 headers, and the PR 1 check allows the route's permission. */
function mockAttestor(permissionOf) {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url, 'http://x');
      const json = (code, o) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(o));
      };
      const headers = req.headers;
      const recordB64 = headers['x-delegation-record'];
      const delegationSig = headers['x-delegation-signature'];
      const findings = { url: req.url, method: req.method, delegated: !!recordB64, body: Buffer.concat(chunks).toString('utf8') };
      const permission = permissionOf(req, url);
      const body = () => JSON.parse(findings.body || '{}');
      if (permission || url.pathname === '/start') {
        let signer = null;
        if (headers['x-auth-message']) {
          signer = getAddress(await recoverMessageAddress({ message: headers['x-auth-message'], signature: headers['x-auth-signature'] }));
        } else if (body().sandbox_envelope) {
          const env = body().sandbox_envelope;
          const record0 = env.wallet_address;
          findings.envelopeWallet = getAddress(env.wallet_address);
        }
        findings.signer = signer;
        if (recordB64 && delegationSig && signer == null && url.pathname === '/start') {
          const env = body().sandbox_envelope;
          signer = getAddress(await recoverMessageAddress({
            message: Buffer.from(env.signed_message_b64, 'base64').toString('utf8'),
            signature: env.wallet_signature,
          }));
        }
        if (recordB64 && delegationSig && signer) {
          const raw = Buffer.from(recordB64, 'base64').toString('utf8');
          const record = parseDelegationRecord(JSON.parse(raw));
          const verdict = await checkDelegation(
            record, delegationSig, DOMAIN, signer, SEAL, AGENT_SEAL, OWNER.address, permission, now + 10, () => false,
          );
          if (!verdict.allow) { json(403, { error: verdict.refusal }); return; }
          findings.check = 'delegated:allow';
        } else if (signer && getAddress(signer) === getAddress(OWNER.address)) {
          findings.check = 'owner-signed';
        } else {
          json(401, { error: 'neither owner-signed nor delegated' });
          return;
        }
      }
      seen.push(findings);
      if (url.pathname === '/config') return json(200, { chain_id: DOMAIN.chainId });
      if (req.method === 'GET' && url.pathname === '/settings') return json(200, { settings: null, version: 2 });
      if (req.method === 'GET' && url.pathname === '/deployments') {
        findings.owner = url.searchParams.get('owner');
        return json(200, []);
      }
      if (req.method === 'GET' && url.pathname === `/deployment/${SEAL}`) {
        return json(200, { sandbox_id: 'sbx-1', settings_version: 1, provisioned_at: 't' });
      }
      if (req.method === 'POST' && url.pathname === '/start') return json(200, { ok: true });
      res.writeHead(404).end('{}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen })));
}

test('day-to-day attestor calls run under the login: holder signature plus the record headers', async () => {
  const s = await mockAttestor((req, url) =>
    url.pathname === '/settings' ? 'settings' : url.pathname === '/deployments' ? 'status' : undefined);
  try {
    const session = await login();
    const ag = new AgentDNA({
      attestorUrl: `http://127.0.0.1:${s.port}`,
      addresses: ADDRESSES,
      delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey },
    });
    const doc = await ag.agent.getSettings(SEAL);
    assert.deepEqual(doc, { settings: null, version: 2 });
    assert.equal(s.seen[0].delegated, true);
    assert.equal(s.seen[0].check, 'delegated:allow');
    assert.equal(s.seen[0].signer, getAddress(session.holder));

    const rows = await ag.agent.listMyDeployments();
    assert.deepEqual(rows, []);
    assert.equal(s.seen.find((r) => r.url.startsWith('/deployments?owner=')).owner, OWNER.address);
  } finally {
    s.server.close();
  }
});

test('lifecycle (start) signs the sandbox envelope as the holder with the record headers', async () => {
  const s = await mockAttestor((req, url) => (url.pathname === '/start' ? 'start' : undefined));
  try {
    const session = await login();
    const ag = new AgentDNA({
      attestorUrl: `http://127.0.0.1:${s.port}`,
      addresses: ADDRESSES,
      delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey },
    });
    await ag.agent.start(SEAL, { sandboxId: 'sbx-1' });
    const start = s.seen.find((r) => r.url === '/start');
    assert.equal(start.delegated, true);
    assert.equal(start.check, 'delegated:allow');
    const envelope = JSON.parse(start.body).sandbox_envelope;
    const decoded = Buffer.from(envelope.signed_message_b64, 'base64').toString('utf8');
    // decoded in the local b64; the holder signed it
    const s2 = getAddress(await recoverMessageAddress({ message: decoded, signature: envelope.wallet_signature }));
    assert.equal(s2, getAddress(session.holder));
    assert.equal(envelope.wallet_address, getAddress(session.holder));
  } finally {
    s.server.close();
  }
});

test('money and ownership still ask the wallet: setOperator refuses under the login alone', async () => {
  const session = await login();
  const ag = new AgentDNA({
    attestorUrl: 'http://127.0.0.1:1',
    addresses: ADDRESSES,
    delegation: { record: session.record, signature: session.signature, holderKey: session.holderKey },
  });
  await assert.rejects(
    ag.agent.setOperator(SEAL, '0x' + '04'.repeat(20)),
    /never delegate/,
  );
});

test('without a delegation an owner-signed request carries no delegation headers', async () => {
  const s = await mockAttestor((req, url) => url.pathname === '/settings' ? 'settings' : undefined);
  try {
    const ag = new AgentDNA({
      attestorUrl: `http://127.0.0.1:${s.port}`,
      addresses: ADDRESSES,
      account: OWNER,
    });
    await ag.agent.getSettings(SEAL);
    assert.equal(s.seen[0].delegated, false);
    assert.equal(s.seen[0].check, 'owner-signed');
    assert.equal(s.seen[0].signer, getAddress(OWNER.address));
  } finally {
    s.server.close();
  }
});
