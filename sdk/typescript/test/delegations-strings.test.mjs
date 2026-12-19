import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const { parseDelegationRecordB64 } = await import('../dist/index.js');
const VECTORS = JSON.parse(readFileSync(new URL('../../../docs/delegation-vectors.json', import.meta.url), 'utf8'));

const byName = (name) => {
  const m = VECTORS.malformed_records.find((v) => v.name === name);
  assert.ok(m, `the vectors file carries ${name}`);
  return m;
};

const wireOf = (m) => {
  if (m.header) return m.header;
  if (m.raw_hex) return Buffer.from(m.raw_hex, 'hex').toString('base64');
  const json = m.record ? JSON.stringify(m.record) + ' '.repeat(m.pad_spaces ?? 0) : m.raw;
  return Buffer.from(json, 'utf8').toString('base64');
};

test('odd strings are malformed_record on the wire', () => {
  for (const name of ['permission_null', 'kind_lone_surrogate', 'kind_invalid_utf8']) {
    assert.throws(() => parseDelegationRecordB64(wireOf(byName(name))), /malformed_record/, name);
  }
});

test('the header wire is canonical base64 within 8 KiB', () => {
  assert.throws(() => parseDelegationRecordB64(wireOf(byName('record_base64_trailing_bits'))), /malformed_record/, 'record_base64_trailing_bits');
  assert.throws(() => parseDelegationRecordB64(wireOf(byName('record_over_8kib'))), /malformed_record/, 'record_over_8kib');
});

test('a fresh record still parses on the wire', () => {
  const good = VECTORS.cases[0].record;
  const parsed = parseDelegationRecordB64(Buffer.from(JSON.stringify(good), 'utf8').toString('base64'));
  assert.deepEqual([...parsed.permissions], good.permissions);
});
