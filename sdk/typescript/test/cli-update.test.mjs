/**
 * `0g-agentdna update` picks its target: the newer of npm `latest` and the
 * connected attestor's /config cli_latest (valid, and on npm under that
 * exact version when it is newer than the running one); never an older
 * version. fetch is
 * injected (unit tests) or replaced through --require (the spawned CLI);
 * nothing here reaches the network, and every spawned CLI gets an empty
 * XDG_CONFIG_HOME so the real config can never be read or written.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { compareSemver, isSemver, precedenceVersion, selectTarget } from '../dist/cli/commands/update.js';

const sdk = join(dirname(fileURLToPath(import.meta.url)), '..');
const PKG = '@0gfoundation/0g-agentdna';
const ATTESTOR = 'https://attestor.example';
const LATEST_URL = 'https://registry.npmjs.org/%400gfoundation%2F0g-agentdna/latest';
const versionUrl = (v) => `https://registry.npmjs.org/%400gfoundation%2F0g-agentdna/${v}`;

/** fetch double: routes by URL, records every call. A route value is a
 *  Response factory, or an Error to throw (network failure). */
function fakeFetch(routes) {
  const calls = [];
  const impl = async (url) => {
    calls.push(String(url));
    const r = routes[String(url)];
    if (r === undefined) return new Response('not found', { status: 404 });
    if (r instanceof Error) throw r;
    return r();
  };
  return { impl, calls };
}
const json = (body, status = 200) => () => new Response(JSON.stringify(body), { status });

/** attestorUrl: null = none configured. */
async function pick(current, routes, attestorUrl = ATTESTOR) {
  const f = fakeFetch(routes);
  const notes = [];
  const target = await selectTarget({ name: PKG, current, attestorUrl: attestorUrl ?? undefined, fetchImpl: f.impl, notify: (l) => notes.push(l) });
  return { target, calls: f.calls, notes };
}

test('attestor asks for a newer version that npm has: install exactly that one', async () => {
  const { target, calls } = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.0' }),
    [versionUrl('0.6.0')]: json({ version: '0.6.0' }),
    [LATEST_URL]: json({ version: '0.5.3' }),
  });
  assert.deepEqual(target, { version: '0.6.0', source: 'attestor', attestorUrl: ATTESTOR });
  assert.deepEqual(calls, [`${ATTESTOR}/config`, versionUrl('0.6.0'), LATEST_URL]);
});

test('npm latest past the attestor\'s version: one run reaches latest', async () => {
  const { target } = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.0' }),
    [versionUrl('0.6.0')]: json({ version: '0.6.0' }),
    [LATEST_URL]: json({ version: '0.6.1' }),
  });
  assert.deepEqual(target, { version: '0.6.1', source: 'npm', attestorUrl: null });
  const tie = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.0' }),
    [versionUrl('0.6.0')]: json({ version: '0.6.0' }),
    [LATEST_URL]: json({ version: '0.6.0' }),
  });
  assert.deepEqual(tie.target, { version: '0.6.0', source: 'attestor', attestorUrl: ATTESTOR }, 'a tie names the attestor');
});

test('attestor asks for the running or an older version: reported, never looked up', async () => {
  // a testnet owner on 0.6.0 while npm latest is 0.5.3: the report names 0.6.0, not 0.5.3
  for (const asked of ['0.6.0', '0.5.3']) {
    const { target, calls, notes } = await pick('0.6.0', {
      [`${ATTESTOR}/config`]: json({ cli_latest: asked }),
      [LATEST_URL]: json({ version: '0.5.3' }),
    });
    assert.deepEqual(target, { version: asked, source: 'attestor', attestorUrl: ATTESTOR }, asked);
    assert.deepEqual(calls, [`${ATTESTOR}/config`, LATEST_URL], `${asked}: no exact-version lookup`);
    assert.ok(!notes.some((n) => n.includes('using npm latest')), `${asked}: nothing to explain`);
  }
  const { target } = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.5.3' }),
    [LATEST_URL]: json({ version: '0.6.0' }),
  });
  assert.deepEqual(target, { version: '0.6.0', source: 'npm', attestorUrl: null });
});

test('attestor asks for a version npm does not have: npm latest, with one note', async () => {
  const { target, calls, notes } = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.1' }),
    [LATEST_URL]: json({ version: '0.5.3' }),
  });
  assert.deepEqual(target, { version: '0.5.3', source: 'npm', attestorUrl: null });
  assert.deepEqual(calls, [`${ATTESTOR}/config`, versionUrl('0.6.1'), LATEST_URL]);
  assert.equal(notes.filter((n) => n.includes('using npm latest')).length, 1);
  assert.match(notes.join('\n'), /asks for 0\.6\.1, which npm does not have \(HTTP 404\) — using npm latest/);
});

test('attestor unreachable, failing or silent about the CLI: npm latest', async () => {
  const cases = {
    unreachable: [new Error('connect ECONNREFUSED'), /did not answer \(connect ECONNREFUSED\)/],
    'HTTP 502': [json({ error: 'bad gateway' }, 502), /\/config returned HTTP 502/],
    'no cli_latest': [json({ chain_id: 16602 }), /names no CLI version/],
    'empty cli_latest': [json({ cli_latest: '  ' }), /names no CLI version/],
    'not JSON': [() => new Response('<html>', { status: 200 }), /\/config is not a JSON object/],
  };
  for (const [label, [config, said]] of Object.entries(cases)) {
    const { target, notes } = await pick('0.5.3', { [`${ATTESTOR}/config`]: config, [LATEST_URL]: json({ version: '0.6.0' }) });
    assert.deepEqual(target, { version: '0.6.0', source: 'npm', attestorUrl: null }, label);
    assert.match(notes.join('\n'), said, label);
  }
});

test('attestor names an invalid version: never fetched from npm, npm latest instead', async () => {
  for (const bad of ['v0.6.0', '0.6', '0.6.0.1', '06.0.0', '0.6.0+build.1', 'latest', '../../evil', 42]) {
    const { target, calls, notes } = await pick('0.5.3', {
      [`${ATTESTOR}/config`]: json({ cli_latest: bad }),
      [LATEST_URL]: json({ version: '0.5.3' }),
    });
    assert.deepEqual(target, { version: '0.5.3', source: 'npm', attestorUrl: null }, String(bad));
    assert.deepEqual(calls, [`${ATTESTOR}/config`, LATEST_URL], `${bad}: no lookup of an invalid version`);
    if (typeof bad === 'string') assert.match(notes.join('\n'), /not a valid version|names no CLI version/, bad);
  }
});

test('no attestor configured: /config is never asked, npm latest as before', async () => {
  const { target, calls } = await pick('0.5.3', { [LATEST_URL]: json({ version: '0.6.0' }) }, null);
  assert.deepEqual(target, { version: '0.6.0', source: 'npm', attestorUrl: null });
  assert.deepEqual(calls, [LATEST_URL]);
});

test('npm latest unreachable or malformed is an error, as before', async () => {
  await assert.rejects(pick('0.5.3', { [LATEST_URL]: new Error('getaddrinfo ENOTFOUND') }, null), /npm registry unreachable/);
  await assert.rejects(pick('0.5.3', { [LATEST_URL]: json({}, 503) }, null), /HTTP 503/);
  await assert.rejects(pick('0.5.3', { [LATEST_URL]: json({ version: 'nope' }) }, null), /no valid version/);
  await assert.rejects(pick('0.5.3', { [LATEST_URL]: () => new Response('<html>', { status: 200 }) }, null), /no valid version/);
});

test('npm latest unreachable but the attestor\'s newer version is on npm: that version, with one note', async () => {
  const { target, notes } = await pick('0.5.3', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.0' }),
    [versionUrl('0.6.0')]: json({ version: '0.6.0' }),
    [LATEST_URL]: new Error('The operation was aborted due to timeout'),
  });
  assert.deepEqual(target, { version: '0.6.0', source: 'attestor', attestorUrl: ATTESTOR });
  assert.match(notes.join('\n'), /npm registry unreachable: .*timeout — using the version https:\/\/attestor\.example asks for/);
});

test('npm lookups carry a timeout', async () => {
  const signals = [];
  await selectTarget({
    name: PKG, current: '0.5.3', attestorUrl: ATTESTOR, notify: () => {},
    fetchImpl: async (url, init) => {
      signals.push([String(url), init?.signal instanceof AbortSignal]);
      if (String(url) === `${ATTESTOR}/config`) return new Response(JSON.stringify({ cli_latest: '0.6.0' }));
      return new Response(JSON.stringify({ version: '0.6.0' }));
    },
  });
  assert.deepEqual(signals, [[`${ATTESTOR}/config`, true], [versionUrl('0.6.0'), true], [LATEST_URL, true]]);
});

test('a running version with build metadata compares without it; one that is not semver is refused', async () => {
  const { target } = await pick('0.5.3+local', {
    [`${ATTESTOR}/config`]: json({ cli_latest: '0.6.0' }),
    [versionUrl('0.6.0')]: json({ version: '0.6.0' }),
    [LATEST_URL]: json({ version: '0.5.3' }),
  });
  assert.deepEqual(target, { version: '0.6.0', source: 'attestor', attestorUrl: ATTESTOR });
  assert.equal(precedenceVersion('0.6.0+git.abc'), '0.6.0');
  assert.equal(precedenceVersion('0.6.0-rc.1'), '0.6.0-rc.1');
  await assert.rejects(pick('dev', { [LATEST_URL]: json({ version: '0.5.3' }) }, null), /running CLI's version "dev" is not a semver version/);
});

test('semver: validity and precedence, pre-releases included', () => {
  for (const v of ['0.6.0', '10.20.30', '1.0.0-rc.1', '1.0.0-alpha-1.0', '1.0.0-0.3.7']) assert.ok(isSemver(v), v);
  for (const v of ['', '1', '1.2', '1.2.3.4', '01.2.3', '1.2.3-', '1.2.3-01', '1.2.3+meta', ' 1.2.3', 'v1.2.3']) assert.ok(!isSemver(v), v);
  // semver 2.0.0 §11 example order
  const order = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0'];
  for (let i = 1; i < order.length; i++) {
    assert.ok(compareSemver(order[i - 1], order[i]) < 0, `${order[i - 1]} < ${order[i]}`);
    assert.ok(compareSemver(order[i], order[i - 1]) > 0, `${order[i]} > ${order[i - 1]}`);
  }
  assert.ok(compareSemver('0.5.10', '0.5.9') > 0, 'numeric, not lexicographic');
  assert.equal(compareSemver('0.6.0', '0.6.0'), 0);
});

// --- the command end to end, fetch replaced through --require -------------

function runUpdate(fetchSource, env) {
  const dir = mkdtempSync(join(tmpdir(), 'agentdna-update-'));
  const mock = join(dir, 'fetch.cjs');
  writeFileSync(mock, fetchSource);
  return spawnSync(process.execPath, ['--require', mock, join(sdk, 'dist', 'cli', 'main.js'), 'update', '--json'], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, 'config'), ...env },
  });
}

test('update --json names the attestor as the source and keeps its fields', () => {
  const { version } = JSON.parse(readFileSync(join(sdk, 'package.json'), 'utf8'));
  const [major, minor] = version.split('.').map(Number);
  const next = `${major}.${minor + 1}.0`;
  const r = runUpdate(`
    globalThis.fetch = async (url) => {
      url = String(url);
      if (url === '${ATTESTOR}/config') return new Response(JSON.stringify({ cli_latest: '${next}' }), { status: 200 });
      if (url === '${versionUrl(next)}') return new Response(JSON.stringify({ version: '${next}' }), { status: 200 });
      if (url === '${LATEST_URL}') return new Response(JSON.stringify({ version: '${version}' }), { status: 200 });
      throw new Error('unexpected fetch ' + url);
    };
  `, { AGENTIC_ATTESTOR_URL: `${ATTESTOR}/` });
  assert.equal(r.status, 0, r.stderr);
  const { ok, data } = JSON.parse(r.stdout);
  assert.equal(ok, true);
  // A checkout is a development copy: reported, never installed over.
  assert.deepEqual(data, {
    name: PKG, current: version, latest: next, source: 'attestor', attestorUrl: ATTESTOR, updated: false, dev: true,
  });
});

test('update --json without an attestor reports npm as the source', () => {
  const { version } = JSON.parse(readFileSync(join(sdk, 'package.json'), 'utf8'));
  const r = runUpdate(`
    globalThis.fetch = async (url) => {
      if (String(url) === '${LATEST_URL}') return new Response(JSON.stringify({ version: '${version}' }), { status: 200 });
      throw new Error('unexpected fetch ' + url);
    };
  `, {});
  assert.equal(r.status, 0, r.stderr);
  const { data } = JSON.parse(r.stdout);
  assert.deepEqual(data, {
    name: PKG, current: version, latest: version, source: 'npm', attestorUrl: null, updated: false, dev: true,
  });
});
