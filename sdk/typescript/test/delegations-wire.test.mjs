import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.XDG_CONFIG_HOME ??= '/tmp/delegations-xdg';

const { parseDelegationRecordB64 } = await import('../dist/index.js');

const GOOD = '{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","agents":[],"permissions":["status","session","logs","settings","credentials","merge","start","stop"],"expires_at":1766369800,"issued_at":1765851400,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}';

const b64 = (raw) => Buffer.from(raw, 'utf8').toString('base64');

test('odd strings are malformed_record on the wire', () => {
  const permissionNull = '{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","agents":[],"permissions":[null,"status"],"expires_at":1766369800,"issued_at":1765851400,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}';
  const loneSurrogate = '{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"\\ud800","agents":[],"permissions":["status","\\ud800"],"expires_at":1766369800,"issued_at":1765851400,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}';
  for (const [name, raw] of [['permission_null', permissionNull], ['kind_lone_surrogate', loneSurrogate]]) {
    assert.throws(() => parseDelegationRecordB64(b64(raw)), /malformed_record/, name);
  }
  const invalidUtf8 = Buffer.from('7b226f776e6572223a22307842643839373130326138433241453044383833463531363438654561354631374262656638313941222c22686f6c646572223a22307830454661343833396164464165333945333466393336373330323865664233334146304230436637222c226b696e64223a2273657373ff696f6e222c226167656e7473223a5b5d2c227065726d697373696f6e73223a5b22737461747573222c2273657373ff696f6e222c226c6f6773222c2273657474696e6773222c2263726564656e7469616c73222c226d65726765222c227374617274222c2273746f70225d2c22657870697265735f6174223a313736363336393830302c226973737565645f6174223a313736353835313430302c226964223a22307831313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313031227d', 'hex').toString('base64');
  assert.throws(() => parseDelegationRecordB64(invalidUtf8), /malformed_record/, 'kind_invalid_utf8');
});

test('the header wire is canonical base64 within 8 KiB', () => {
  const trailingBits = 'eyJvd25lciI6IjB4QmQ4OTcxMDJhOEMyQUUwRDg4M0Y1MTY0OGVFYTVGMTdCYmVmODE5QSIsImhvbGRlciI6IjB4MEVGYTQ4MzlhZEZBZTM5RTM0ZjkzNjczMDI4ZWZCMzNBRjBCMENmNyIsImtpbmQiOiJzZXNzaW9uIiwiYWdlbnRzIjpbXSwicGVybWlzc2lvbnMiOlsic3RhdHVzIiwic2Vzc2lvbiIsImxvZ3MiLCJzZXR0aW5ncyIsImNyZWRlbnRpYWxzIiwibWVyZ2UiLCJzdGFydCIsInN0b3AiXSwiZXhwaXJlc19hdCI6MTc2NjM2OTgwMCwiaXNzdWVkX2F0IjoxNzY1ODUxNDAwLCJpZCI6IjB4MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEwMSJ9Ch==';
  assert.throws(() => parseDelegationRecordB64(trailingBits), /malformed_record/, 'record_base64_trailing_bits');
  assert.throws(() => parseDelegationRecordB64(b64(GOOD + ' '.repeat(9000))), /malformed_record/, 'record_over_8kib');
  const padded = '{' + ' '.repeat(8192 - GOOD.length) + GOOD.slice(1);
  parseDelegationRecordB64(b64(padded));
  assert.throws(() => parseDelegationRecordB64(b64('{ ' + ' '.repeat(8192 - GOOD.length) + GOOD.slice(1))), /malformed_record/, 'one byte past 8 KiB');
});
