import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { placesOf, warmer } from '../dist/cli/warm.js';
import { routeKeys } from '../dist/cli/commands/interactive.js';

const WARM = fileURLToPath(new URL('../dist/cli/warm.js', import.meta.url));

async function server(answer = (_req, res) => res.end('{"ok":true}')) {
  const seen = { sockets: 0, asked: [] };
  const s = createServer((req, res) => {
    let body = '';
    req.on('data', (x) => { body += x; });
    req.on('end', () => { seen.asked.push({ method: req.method, url: req.url, headers: req.headers, body }); answer(req, res); });
  });
  s.keepAliveTimeout = 60_000;
  s.on('connection', () => { seen.sockets += 1; });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  seen.url = `http://127.0.0.1:${s.address().port}`;
  seen.close = () => { s.closeAllConnections?.(); s.close(); };
  return seen;
}
const until = async (what) => { for (let i = 0; i < 200 && !what(); i++) await new Promise((r) => setTimeout(r, 10)); };

test('a connection outlasts a pause between two commands', async () => {
  const s = await server();
  const run = (keep) => {
    const code = `
      const { keepConnections } = require(${JSON.stringify(WARM)});
      const get = async () => { await (await fetch(process.argv[1])).text(); };
      const wait = (ms) => new Promise((r) => setTimeout(r, ms));
      (async () => {
        const kept = ${keep} && keepConnections();
        await get(); await wait(5200); await get();
        console.log(JSON.stringify({ kept }));
        process.exit(0);
      })();`;
    return new Promise((done) => {
      import('node:child_process').then(({ spawn }) => {
        const p = spawn(process.execPath, ['-e', code, s.url], { stdio: ['ignore', 'pipe', 'inherit'] });
        let o = '';
        p.stdout.on('data', (x) => { o += x; });
        p.on('close', () => done(JSON.parse(o)));
      });
    });
  };
  try {
    const before = s.sockets;
    const { kept } = await run(true);
    assert.equal(s.sockets - before, kept ? 1 : 2, `kept: ${kept}`);
    if (Number(process.versions.node.split('.')[0]) >= 20) assert.equal(kept, true);
  } finally { s.close(); }
});

test('without a dispatcher to replace, fetch stays as it is', () => {
  const code = `
    const slot = Symbol.for('undici.globalDispatcher.1');
    void globalThis.Headers;
    delete globalThis[slot];
    Object.defineProperty(globalThis, 'Headers', { value: undefined, configurable: true });
    const { keepConnections } = require(${JSON.stringify(WARM)});
    console.log(keepConnections());`;
  const p = spawnSync(process.execPath, ['-e', code], { encoding: 'utf8' });
  assert.equal(p.stdout.trim(), 'false', p.stderr);
});

test('the first key opens the connections, the next ones do nothing until they are cold', async (t) => {
  const s = await server();
  try {
    t.mock.timers.enable({ apis: ['Date'] });
    const warm = warmer(async () => [{ url: `${s.url}/health`, times: 3 }, { url: 'http://127.0.0.1:1/', times: 1 }]);
    warm(); warm(); warm();
    await until(() => s.asked.length >= 3);
    warm();
    t.mock.timers.tick(49_000);
    warm();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(s.asked.length, 3);
    assert.equal(s.sockets, 3, 'one connection each');
    t.mock.timers.tick(1_000);
    warm();
    await until(() => s.asked.length >= 6);
    assert.equal(s.asked.length, 6);
  } finally { s.close(); }
});

test('nobody hears of a warm-up that fails', async () => {
  const crashes = [];
  const note = (e) => crashes.push(e);
  process.on('unhandledRejection', note);
  warmer(async () => { throw new Error('no config'); })();
  warmer(async () => [{ url: 'http://127.0.0.1:1/', times: 2 }])();
  await new Promise((r) => setTimeout(r, 100));
  process.off('unhandledRejection', note);
  assert.deepEqual(crashes, []);
});

test('a warm-up asks only what everybody may ask and tells nothing about the owner', async () => {
  const s = await server();
  try {
    const places = placesOf(`${s.url}/`, { chain_rpc: `${s.url}/rpc`, sandbox_endpoint: `${s.url}/sandbox/` });
    assert.deepEqual(places.map((p) => [new URL(p.url).pathname, p.times]), [['/health', 3], ['/rpc', 2], ['/sandbox/api/info', 1]]);
    warmer(async () => places)();
    await until(() => s.asked.length >= 6);
    const usual = new Set(['host', 'connection', 'accept', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'user-agent', 'content-type', 'content-length']);
    for (const a of s.asked) assert.deepEqual(Object.keys(a.headers).filter((h) => !usual.has(h)), [], a.url);
    assert.deepEqual([...new Set(s.asked.filter((a) => a.body).map((a) => JSON.parse(a.body).method))], ['eth_chainId']);
    assert.deepEqual(placesOf(s.url, null).map((p) => p.url), [`${s.url}/health`]);
  } finally { s.close(); }
});

test('on another network the kept connections are let go and new ones opened', async (t) => {
  const s = await server();
  try {
    t.mock.timers.enable({ apis: ['Date'] });
    let network = '192.168.1.7', renewed = 0, looks = 0;
    const warm = warmer(async () => [{ url: `${s.url}/health`, times: 1 }], () => { looks += 1; return network; }, () => { renewed += 1; });
    warm(); warm();
    await until(() => s.asked.length >= 1);
    assert.deepEqual([renewed, s.asked.length], [0, 1]);
    network = '10.0.0.3';
    for (let key = 0; key < 500; key += 1) warm();
    assert.deepEqual([looks, renewed], [1, 0], 'a paste asks for the network once');
    t.mock.timers.tick(1_000);
    warm(); warm();
    assert.equal(looks, 2);
    await until(() => s.asked.length >= 2);
    await new Promise((r) => setTimeout(r, 60));
    assert.deepEqual([renewed, s.asked.length], [1, 2]);
  } finally { s.close(); }
});

test('each key is heard, also while the session view takes them all', () => {
  const stdin = new EventEmitter();
  const heard = [];
  stdin.on('keypress', (k) => heard.push(`shell ${k}`));
  let each = 0;
  const keys = routeKeys(stdin, () => { each += 1; });
  stdin.emit('keypress', 'a', {});
  keys.use((k) => { heard.push(`view ${k}`); });
  stdin.emit('keypress', 'b', {});
  keys.use(null);
  stdin.emit('keypress', 'c', {});
  assert.deepEqual(heard, ['shell a', 'view b', 'shell c']);
  assert.equal(each, 3);
});
