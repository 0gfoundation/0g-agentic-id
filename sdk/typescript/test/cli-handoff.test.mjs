// The agent hands its browser to the owner: the CLI opens the standby page
// (handoff.ts), only the agent's own, once per link.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { standbyLinkOf, onBrowserHandoff, opener } from '../dist/cli/handoff.js';

const AGENT = 'https://8080-1abaa51b.sandbox-dev.example.io';
const LINK = `${AGENT}/api/browser-live?t=DqfaE8CikxaUt4_VSd6QZqsk`;
const result = (tool, text) => ({ tool, callId: 'c1', result: { text, chars: text.length, is_error: false } });

test('the standby link comes only from a browser tool, and only for the agent\'s own page', () => {
  assert.equal(standbyLinkOf(result('mcp__browser__browser_handoff', `The whole browser is on your owner's standby page: ask them to open this link: ${LINK}`), AGENT), LINK);
  assert.equal(standbyLinkOf(result('browser_wait', `Standby link: ${LINK} (not open on your owner's side now).`), AGENT), LINK);
  // another origin, another path, extra parameters, another tool, no agent URL
  assert.equal(standbyLinkOf(result('browser_handoff', 'open https://evil.example/api/browser-live?t=abc'), AGENT), null);
  assert.equal(standbyLinkOf(result('browser_handoff', `${AGENT}/api/other?t=abc`), AGENT), null);
  // what follows the token is not part of the link that is opened
  assert.equal(standbyLinkOf(result('browser_handoff', `${LINK}&next=https://evil.example`), AGENT), LINK);
  assert.equal(standbyLinkOf(result('bash', `echo ${LINK}`), AGENT), null);
  assert.equal(standbyLinkOf(result('browser_handoff', LINK), undefined), null);
  assert.equal(standbyLinkOf(undefined, AGENT), null);
});

test('a hand-off opens the page once and says so; with nobody to see a browser it only says so', () => {
  const opened = [];
  const notes = [];
  const open = (cmd, args) => opened.push([cmd, ...args]);
  const link = `${AGENT}/api/browser-live?t=once1`;
  onBrowserHandoff(result('browser_handoff', `open ${link}`), AGENT, (l) => notes.push(l), open, ['open', []]);
  onBrowserHandoff(result('browser_wait', `Standby link: ${link}`), AGENT, (l) => notes.push(l), open, ['open', []]);
  assert.deepEqual(opened, [['open', link]]);
  assert.equal(notes.length, 1);
  assert.match(notes[0], /standby page is open in your browser/);
  const other = `${AGENT}/api/browser-live?t=other2`;
  onBrowserHandoff(result('browser_handoff', other), AGENT, (l) => notes.push(l), open, null);
  assert.equal(opened.length, 1);
  assert.match(notes[1], /open the standby page/);
  assert.ok(notes[1].includes(other));
});

test('the page is opened only where someone can see a browser', () => {
  assert.deepEqual(opener({}, 'darwin', true), ['open', []]);
  assert.deepEqual(opener({ DISPLAY: ':0' }, 'linux', true), ['xdg-open', []]);
  assert.equal(opener({}, 'linux', true), null);
  assert.equal(opener({ SSH_CONNECTION: '1 2 3 4' }, 'darwin', true), null);
  assert.equal(opener({ CI: 'true' }, 'darwin', true), null);
  assert.equal(opener({}, 'darwin', false), null);
});
