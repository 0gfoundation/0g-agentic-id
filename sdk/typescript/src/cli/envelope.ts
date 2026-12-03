/**
 * @file envelope.ts
 * @description Output discipline for the `0g-agentdna` CLI — the gene-layer
 * contract of spec v0.03 §2.2:
 *
 *   - stdout carries DATA ONLY. With `--json` that is exactly one
 *     `{ok, data} | {ok, error}` envelope per invocation, so
 *     `0g-agentdna … --json | jq` never sees anything else.
 *   - Human-facing progress/notes go to stderr, in both modes.
 *   - bigint values serialize as strings (JSON numbers lose precision past
 *     2^53 — agentIds are uint256 on chain).
 *
 * Envelope field names are append-only: adding fields is fine, renaming or
 * removing is a breaking change (scripts and the future skill parse these).
 */

import type { CliError } from './errors';
import { fitLines, termWidth } from './textfit';

/** JSON.stringify replacer: bigint → decimal string. */
export function bigintReplacer(_key: string, value: unknown): unknown {
  return typeof value === 'bigint' ? value.toString() : value;
}

/** Success envelope to stdout (JSON mode). */
export function emitOk(data: unknown): void {
  process.stdout.write(JSON.stringify({ ok: true, data }, bigintReplacer) + '\n');
}

/**
 * Error → output + exit code, honoring the mode:
 *   - JSON mode: the error envelope is DATA — it goes to stdout (a pipeline
 *     reading stdout must see why the command failed), stderr stays quiet.
 *   - Human mode: everything goes to stderr; stdout stays clean.
 * Returns the exit code for the caller to pass to `process.exit`.
 */
export function emitError(err: CliError, json: boolean): number {
  if (json) {
    const error: Record<string, unknown> = { code: err.code, message: err.message };
    if (err.remedy !== undefined) error.remedy = err.remedy;
    if (err.details !== undefined) error.details = err.details;
    process.stdout.write(JSON.stringify({ ok: false, error }, bigintReplacer) + '\n');
  } else {
    const w = termWidth(process.stderr);
    process.stderr.write(`${fitLines(`error (${err.code}): ${err.message}`, w)}\n`);
    if (err.remedy) process.stderr.write(`${fitLines(`  fix: ${err.remedy}`, w)}\n`);
  }
  return err.exitCode;
}

/**
 * Where human-facing lines go instead of stdout and stderr while the
 * interactive shell's framed view is up (interactive.ts openInk): a write
 * straight to the terminal would land under the view and be drawn over.
 */
let humanSink: ((text: string) => void) | null = null;
export function setHumanSink(f: ((text: string) => void) | null): void {
  humanSink = f;
}

/** Human-facing note/progress line — always stderr, never stdout; on a
 *  terminal, wrapped between words at its width (textfit.fitLines). */
export function note(message: string): void {
  if (humanSink) { humanSink(`${message}\n`); return; }
  process.stderr.write(fitLines(message, termWidth(process.stderr)) + '\n');
}

/** Human-mode data line (tables, check lists …) — stdout, non-JSON mode
 *  only; on a terminal, wrapped between words at its width. */
export function print(line: string): void {
  if (humanSink) { humanSink(`${line}\n`); return; }
  process.stdout.write(fitLines(line, termWidth()) + '\n');
}
