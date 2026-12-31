#!/usr/bin/env node
/**
 * @file main.ts
 * @description Entry point of `0g-agentdna` — the diagnostics CLI that ships
 * inside @0gfoundation/0g-agentdna (`bin` in package.json; no extra install,
 * no extra deps — arg parsing is node:util's parseArgs).
 *
 * This file owns: argv parsing, command routing, `--help`/`--version`, and
 * the single error boundary that turns any thrown CliError into the
 * envelope/exit-code contract (spec v0.03 §2.2–2.3). Commands own everything
 * else and never touch process.argv or process.exit.
 */

import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CliError, EXIT, isCancelled } from './errors';
import { plainCliError } from './plain';
import { parseAgentRef } from './ref';
import { didYouMean, fitLines, termWidth } from './textfit';
import { cleanCell } from './commands/cells';
import { emitError, emitOk, note, print } from './envelope';
import { readEnv } from './env';
import { moveRenamedAttestor } from './config';
import type { CommandContext, CommandRun } from './types';
import { run as doctor } from './commands/doctor';
import { run as status } from './commands/status';
import { run as list } from './commands/list';
import { run as update } from './commands/update';
import { run as settings } from './commands/settings';
import { run as providers } from './commands/providers';
import { run as releases } from './commands/releases';
import { dueReleaseNotice } from './releaseNotice';
import { run as cred } from './commands/cred';
import { run as operator } from './commands/operator';
import { run as interactive } from './commands/interactive';

/** One-shot commands. Bare, an agent ref or `use <agent>` opens the
 *  interactive shell instead (see route). */
const COMMANDS: Record<string, CommandRun> = { doctor, status, list, update, settings, cred, operator, providers, releases };

// Help is written for LLM consumption as much as for humans: exact syntax,
// env contract, exit-code semantics, runnable examples — it is the ground
// truth an agent plans against (spec v0.03 §2.4).
const HELP = `0g-agentdna — 0G AgentDNA CLI for the AgenticID protocol
(ships with @0gfoundation/0g-agentdna; no separate install)

USAGE
  0g-agentdna [agent] [options]     the interactive shell (default)
  0g-agentdna <command> [options]   one-shot commands (below)

INTERACTIVE SHELL (default — no command)
  0g-agentdna            Open the shell at its manager prompt (0g-agentdna>).
                         Its commands (\`help\` there lists them all):
    list                 agents on this attestor (* = yours)
    use <agentId|seal>   enter YOUR agent's session, in ANY phase
                         (lifecycle is inside)
    hello <agentId|seal> [full]
                         any agent's public /hello (identity + proof,
                         services one per line, owner routes on one line;
                         full: every field; banks a rating ticket if a
                         wallet is set)
    call <id> [path]     use an agent's service (banks a rating ticket)
    rate <id> [score]    rate an agent on-chain, spending a ticket from
                         call/hello (<1h)
    deploy               new-agent wizard, then chat
    start/stop/reset <id>
                         lifecycle without entering the session (reset
                         asks the key)
    settings <id> [k=v]  show/change the agent's configuration document
    account [topup [dollars]|allow <days>|revoke]
                         what this wallet lets AgentDNA pay for from its
                         0G account, and until when
    balance              prepaid balance + burn rate
    deposit [og]         fund the prepaid balance
    withdraw [og]        refund prepaid funds (time-locked; bare claims)
    ack                  acknowledge the sandbox provider's version
                         (only needed to pay from a deposit;
                         deploy/start/reset do it when it is needed)
    login [provider]     guided setup: attestor URL, owner key, each
                         provider's model key (Enter keeps the current
                         value; keys echo *)
    doctor · status <id> · providers · releases
                         as the one-shot commands below
    whoami · help · quit
  0g-agentdna <agent>    Shortcut (also \`0g-agentdna use <agent>\`): enter
                         that agent's session; /back drops to the manager.

                         In a session: type to talk; Esc / Ctrl-C
                         interrupts the turn in flight (and cancels a
                         /start or /reset wait). Slash: /hello [full]
                         /balance /topup [og] /stop /start /reset
                         /settings [k=v] /agentlog [n] /startuplog [n]
                         /back (or /unuse) /quit.
                         Config persists to ~/.config/0g-agentdna
                         (config.json + credentials at 0600); AGENTIC_*
                         env vars always override the files.
  The shell's other words (login, deploy, balance, …) are not one-shot
  commands: \`0g-agentdna login\` says to run \`0g-agentdna\` and type it
  there. \`0g-agentdna help\` prints this text.

COMMANDS
  doctor           Check every deploy prerequisite (attestor reachable, RPC,
                   wallet, gas, the sandbox provider's version acknowledged —
                   a deposit payer's, sandbox balance). Each failing
                   item prints a remedy. Exit 0 all green; exit 3 otherwise,
                   carrying the FIRST failing check's code. Diagnostics only:
                   its ack and deposit remedies are transactions you run in
                   the shell (\`ack\`, \`deposit\`).
  status <agent>   One agent's full picture: phase, agentId/sealId/agentSeal,
                   failure reason (--json also carries the container url).
                   <agent> is a decimal agentId (33) or a 0x… sealId — the
                   CLI converts between them for you.
  list             List deployments. --mine (owner-signed, needs
                   AGENTIC_PRIVATE_KEY) adds owner-only fields such as the
                   failure reason and sandboxId.
  settings <agent> [k=v …]
                   Show the agent's configuration document (which model it
                   thinks with, and how hard); with key=value assignments,
                   change it. Keys: provider, model, thinking (low|high|max),
                   others (opaque JSON for that framework's own knobs —
                   quote it: others='{"a": 1}'), and on 0g-harness sealed and
                   harness (a version's sha256 from the trust registry's
                   lists, which settings <agent> versions prints; the agent
                   runs a pick while it stays listed). Assignments merge into
                   the stored document; an empty value (thinking=) clears a
                   field.
                   The document is the owner's, so BOTH reading and writing
                   are owner-signed and need AGENTIC_PRIVATE_KEY. A write is a
                   compare-and-swap against the version just read: if another
                   client changed the document meanwhile, it is refused (exit
                   3, SETTINGS_CONFLICT) rather than overwriting them. The
                   model advisory uses its provider catalog. Provider changes
                   need a matching key and image support, then require reset.
  cred <agent> [ls|set|rm|connect|disconnect|reveal|pending|approve|deny|log]
                   The owner's credentials for the agent (API keys, tokens).
                   The agent writes [[credential:<name>]] where a key goes;
                   sealed fills it in on the way out, only for the hosts and
                   positions you allowed, and hides it in responses. The
                   value is read from stdin or a prompt that does not echo,
                   never from an argument, and is sealed to the agent before
                   it leaves this machine.
                     cred <agent>                       list (never values)
                     cred <agent> set <name> [k=v …]    add or change one.
                       Keys: preset=<name> (see cred presets), host=a,b,
                       header='Name: … {v} …', basic=<user>, query=<param>,
                       body=<field>, path=yes, use=inject|token_only|sign,
                       signer=<json> (with use=sign: sigv4, hmac, jwt or
                       wallet; the key is never sent, sealed signs with it),
                       token=<json>, writeback=yes|no, reveal=yes|no,
                       expires=<YYYY-MM-DD|unix>, desc=…
                       preset=oauth2-refresh|oauth2-client token_url=…
                       client_id=… api_host=… [client_secret=<entry>]
                       [scope=…]: sealed trades the value for access tokens
                     cred <agent> rm <name>             remove one
                     cred <agent> connect <name> <mcp-url>
                                                        connect an MCP server:
                                                        log in through the link
                                                        it prints; sealed keeps
                                                        the tokens, refreshes
                                                        them
                     cred <agent> disconnect <name>     revoke it at the server
                                                        (when it offers that)
                                                        and remove it
                     cred <agent> reveal <name> on|off  the agent may read it
                     cred <agent> pending               requests waiting
                     cred <agent> approve|deny <id>     decide one (id prefix)
                     cred <agent> log [n]               what the agent did
                     cred pending                       counts, all your agents
                     cred notify [<email>|off]          email when one waits
                     cred presets                       presets, where to
                                                        create each key
                   Owner-signed (all but cred presets); needs
                   AGENTIC_PRIVATE_KEY. A write is a compare-and-swap like
                   settings (CREDENTIALS_CONFLICT, exit 3).
  operator         Delegation records a platform acts under on the
                   owner's agents (docs/delegations.md). Owner-signed
                   (AGENTIC_PRIVATE_KEY) and registered at the attestor.
                     operator issue <holder> --agents <id,…>
                                    --permissions <name,…> [--expires <days>]
                                    issue an operator record for the
                                    platform's wallet <holder>: one wallet
                                    signature, then one JSON object
                                    {record, signature} on stdout to hand
                                    to the platform. --permissions takes
                                    only start, stop, status, session, logs,
                                    settings, merge (never credentials).
                     operator list   the owner's operator records and
                                    their state (active, expired, revoked)
                     operator revoke <id>
                                    revoke one by its id (operator list)
                                    with the owner's signature
  providers        Read the platform provider registry (--json for export).
  releases         The attestor's release notices: what each release
                   changed, the images it replaces and when their
                   transition period ends; with AGENTIC_PRIVATE_KEY, which
                   of your agents still run one (reset them before then).
                   Other commands print a short notice when one is due:
                   weekly, daily in the last 7 days (stderr, terminals only).
  update           Self-update to the CLI version the attestor asks for
                   (/config cli_latest, when newer and on npm), else npm's
                   latest; never to an older one (a git-checkout/npm-link
                   copy is reported, not overwritten). --json only reports.

OPTIONS
  --json           Machine output: stdout carries exactly one
                   {ok, data | error} envelope; all progress goes to stderr.
                   error = {code, message, remedy?, details?}. Bigints are
                   decimal strings; absent values are null, not omitted.
                   doctor packs its per-check results (status pass|fail|skip)
                   under (data|error.details).checks.
  --mine           (list) only deployments owned by AGENTIC_PRIVATE_KEY.
  --phase <p>      (list) filter: deploying|running|stopped|offline|failed.
  --agents <id,…>  (operator issue) the agents the record covers: decimal
                   agentIds or 0x… sealIds, separated by commas.
  --permissions <name,…>
                   (operator issue) what the platform may do, from start,
                   stop, status, session, logs, settings, merge.
  --expires <days> (operator issue) when the record stops working; omitted,
                   it never does.
  --help           Show this help.
  --version        Print the package version (identical to the SDK's).

ENVIRONMENT (each overrides what \`login\` saved)
  AGENTIC_ATTESTOR_URL   required unless saved by login. Attestor base URL —
                         one URL selects the whole environment (contracts,
                         RPC, appIds).
  AGENTIC_PRIVATE_KEY    optional. Owner key (0x… hex). Env or login only —
                         there is deliberately no flag for it.
  AGENTIC_RPC_URL        optional. Overrides the RPC the attestor advertises.
  AGENTDNA_API_KEY_PROVIDER / AGENTDNA_API_KEY
                         optional, set together. Inference key for deploy/
                         reset with that provider (e.g. openai); overrides the
                         one stored by login. A key without its provider is
                         refused.
  AGENTIC_API_KEY        optional. Legacy override for the 0g-compute key only.
  AGENTIC_VERIFIED_FEEDBACK_ADDR / AGENTIC_FEEDBACK_BATCHER_ADDR
                         optional. Reputation-pair address overrides for
                         attestors whose /config doesn't advertise them yet.
                         The registry must be the one the agents' sealed
                         proxy signs serve-proofs for, or every proof fails
                         verification.

EXIT CODES
  0 success · 1 unknown · 2 usage error (incl. unknown command/agent — branch
  on error.code to tell them apart) · 3 fixable precondition (run the error's
  remedy, then retry) · 4 timeout (check again later) · 5 auth (stop) ·
  130 cancelled at a prompt (Ctrl-C)

EXAMPLES
  0g-agentdna                       # the shell: list, deploy, chat, …
  0g-agentdna 286                   # straight into agent 286's session
  0g-agentdna doctor
  0g-agentdna status 33
  0g-agentdna settings 286
  0g-agentdna settings 286 model=0gm-1.0-35b-a3b thinking=high
  echo "$GITHUB_TOKEN" | 0g-agentdna cred 286 set github preset=github
  0g-agentdna list --mine --phase failed --json | jq -r '.data[].sealId'
  0g-agentdna operator issue 0xPlatform… --agents 286 --permissions start,stop
  0g-agentdna operator list
  0g-agentdna operator revoke 0x…`;

/** Package version, read at runtime from the SDK's own package.json
 *  (dist/cli/main.js → ../../package.json). */
function packageVersion(): string {
  const raw = readFileSync(join(__dirname, '..', '..', 'package.json'), 'utf8');
  return (JSON.parse(raw) as { version: string }).version;
}

/** The interactive shell's words that are not one-shot commands. */
const SHELL_WORDS = [
  'login', 'whoami', 'deploy', 'balance', 'deposit', 'withdraw', 'ack', 'hello', 'call', 'rate',
  'start', 'stop', 'reset', 'retry', 'clone', 'transfer', 'authorizer', 'grant', 'revoke', 'quit',
];

/**
 * Which command runs: a one-shot command by name; the interactive shell for
 * nothing, an agent reference (an agentId is decimal and a sealId 0x…, so
 * neither collides with a command name) or `use <agent>`. A word of the
 * shell's is refused with where to type it; any other word is an unknown
 * command, with the nearest known one when it looks like a typo.
 */
function route(positionals: string[]): { run: CommandRun; rest: string[]; command?: string } {
  const [first, ...rest] = positionals;
  if (!first) return { run: interactive, rest: [] };
  if (Object.prototype.hasOwnProperty.call(COMMANDS, first)) return { run: COMMANDS[first], rest, command: first };
  if (first === 'use') {
    parseAgentRef(rest[0]);
    return { run: interactive, rest };
  }
  if (/^(?:\d+|0x[0-9a-fA-F]*)$/.test(first)) return { run: interactive, rest: positionals };
  const typed = cleanCell(first);
  if (SHELL_WORDS.includes(first)) {
    throw new CliError('UNKNOWN_COMMAND', `\`${typed}\` is a command of the interactive shell, not a one-shot one`, {
      remedy: `run \`0g-agentdna\` and type \`${cleanCell(positionals.join(' '))}\` there`,
    });
  }
  const near = didYouMean(first, ['help', ...Object.keys(COMMANDS), ...SHELL_WORDS]);
  throw new CliError('UNKNOWN_COMMAND', `unknown command: ${typed}`, {
    remedy: near === undefined
      ? '0g-agentdna --help lists the commands'
      : SHELL_WORDS.includes(near)
        ? `did you mean \`${near}\`? It is a shell command: run \`0g-agentdna\` and type it there`
        : `did you mean \`0g-agentdna ${near}\`?`,
  });
}

async function main(): Promise<number> {
  // parseArgs throws on unknown/malformed flags — surfaced as exit 2 below.
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    strict: true,
    options: {
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
      version: { type: 'boolean', default: false },
      mine: { type: 'boolean', default: false },
      phase: { type: 'string' },
      agents: { type: 'string' },
      permissions: { type: 'string' },
      expires: { type: 'string' },
    },
  });

  if (values.version) {
    if (values.json) emitOk({ version: packageVersion() });
    else print(packageVersion());
    return EXIT.OK;
  }
  if (values.help) {
    print(HELP);
    return EXIT.OK;
  }

  if (positionals[0] === 'help') {
    print(HELP);
    return EXIT.OK;
  }
  const { run, rest, command } = route(positionals);
  const isCommand = command !== undefined;

  // The public attestors were renamed: a saved earlier address moves to the
  // current one before the environment is read.
  const moved = moveRenamedAttestor();
  if (moved) note(`saved attestor address updated: ${moved.from} → ${moved.to} (same attestor, new name)`);

  const ctx: CommandContext = {
    env: readEnv(),
    json: values.json,
    positionals: rest,
    flags: { mine: values.mine, phase: values.phase, agents: values.agents, permissions: values.permissions, expires: values.expires },
  };
  // The release notice runs alongside a one-shot command and prints after it,
  // on stderr, in a terminal only; it waits at most 1.5 s past the command.
  const noticeAbort = new AbortController();
  const notice = isCommand && command !== 'releases' && command !== 'update' && !ctx.json && process.stderr.isTTY
    ? dueReleaseNotice(ctx.env, noticeAbort.signal)
    : null;
  try {
    await run(ctx);
  } catch (e) {
    noticeAbort.abort();
    throw e;
  }
  if (notice) {
    const due = await Promise.race([notice, new Promise<null>((r) => setTimeout(() => r(null), 1500).unref())]);
    noticeAbort.abort();
    if (due) {
      process.stderr.write(`\n${fitLines(due.lines.map((l) => `  ${l}`).join('\n'), termWidth(process.stderr))}\n`);
      due.shown();
    }
  }
  return EXIT.OK;
}

// Single error boundary. `--json` is detected from raw argv so the envelope
// contract holds even when parseArgs itself is what threw.
// `process.exitCode` (not `process.exit()`): exit() can truncate stdout when
// it's a pipe — a natural exit drains the write buffers first, which the
// envelope contract depends on.
const wantJson = process.argv.includes('--json');
main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e: unknown) => {
    // Ctrl-C at a one-shot command's prompt: the owner stopped it, nothing
    // failed. 130 is the shell's code for an interrupted command.
    if (isCancelled(e) && !wantJson) {
      process.stderr.write('cancelled\n');
      process.exitCode = 130;
      return;
    }
    // node:util's parseArgs errors carry ERR_PARSE_ARGS_* codes — usage, exit 2.
    const nodeCode = (e as { code?: string }).code ?? '';
    // Own wording, not node:util's raw parseArgs prose (its "place it at the
    // end of the command after '--'" advice means nothing to end users).
    const err =
      nodeCode.startsWith('ERR_PARSE_ARGS')
        ? new CliError(
            'BAD_FLAG',
            nodeCode === 'ERR_PARSE_ARGS_UNKNOWN_OPTION'
              ? `unknown flag: ${((e as Error).message.match(/'(--?[^']+)'/) ?? [])[1] ?? '(see --help)'}`
              : 'malformed command-line arguments',
            { remedy: '0g-agentdna --help' },
          )
        : plainCliError(e);
    process.exitCode = emitError(err, wantJson);
  });
