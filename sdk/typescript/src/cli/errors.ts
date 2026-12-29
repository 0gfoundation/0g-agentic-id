/**
 * @file errors.ts
 * @description Error codes + exit-code semantics for the `0g-agentdna` CLI —
 * part of the gene-layer contract (spec v0.03 §2.3) consumed by scripts and
 * agents. Both the code strings and the code→exit mapping are APPEND-ONLY:
 * adding a code is fine, renaming or renumbering is a breaking change.
 *
 * Exit-code semantics (what a non-JSON-parsing caller should do next):
 *   0 — success
 *   1 — unknown/internal error: report it, retrying won't help
 *   2 — usage error: fix the arguments and re-run
 *   3 — fixable precondition: run `error.remedy`, then re-run
 *   4 — timeout: the operation may still complete; check status later
 *   5 — auth/ownership: stop; a different key is needed
 */

/** Machine-readable error codes. Append-only — never rename. */
export type ErrorCode =
  // exit 1 — unknown/internal
  | 'UNKNOWN'
  | 'NOT_IMPLEMENTED'
  // exit 2 — usage
  | 'UNKNOWN_COMMAND'
  | 'BAD_FLAG'
  | 'BAD_AGENT_REF'
  | 'AGENT_NOT_FOUND'
  // exit 3 — fixable precondition (error.remedy tells the caller how)
  | 'MISSING_ATTESTOR_URL'
  | 'ATTESTOR_UNREACHABLE'
  | 'RPC_UNREACHABLE'
  | 'WALLET_REQUIRED'
  | 'PREFLIGHT_GAS'
  | 'PREFLIGHT_ACK'
  | 'PREFLIGHT_BALANCE'
  | 'SETTINGS_CONFLICT'
  | 'CREDENTIALS_CONFLICT'
  | 'INFERENCE_KEY_REQUIRED'
  | 'INFERENCE_PROVIDER_UNSUPPORTED'
  /** The agent has no agentId yet (still being minted, or its deploy failed
   *  before the mint): what needs one waits, or `retry` resumes it. */
  | 'AGENT_NOT_READY'
  /** The agent's runtime image predates what was asked; a reset moves it to
   *  the current image. */
  | 'RUNTIME_TOO_OLD'
  /** What was asked needs the agent running; start (or reset) it. */
  | 'AGENT_NOT_RUNNING'
  // exit 4 — timeout
  | 'TIMEOUT'
  // exit 5 — auth/ownership
  | 'AUTH_REJECTED'
  /** The 0G account way of a sandbox: its refusals and answers. */
  | 'ACCOUNT_REFUSED'
  | 'SELLER_WRONG_SELLER'
  | 'SELLER_NOT_THE_PAYER'
  | 'SELLER_SANDBOX_BROKER_UNAVAILABLE'
  | 'GRANT_SUPERSEDED'
  | 'SANDBOX_GRANT_MISSING'
  /** Storage v2, paid by a card from a 0G account: its refusals. */
  | 'STORAGE_CARD_MISSING'
  | 'STORAGE_REFUSED'
  | 'STORAGE_CARD_REFUSED';



/** Semantic exit codes (see file header for caller guidance). */
export const EXIT = {
  OK: 0,
  UNKNOWN: 1,
  USAGE: 2,
  REMEDIABLE: 3,
  TIMEOUT: 4,
  AUTH: 5,
} as const;

const EXIT_BY_CODE: Record<ErrorCode, number> = {
  STORAGE_CARD_MISSING: EXIT.REMEDIABLE,
  STORAGE_REFUSED: EXIT.REMEDIABLE,
  STORAGE_CARD_REFUSED: EXIT.REMEDIABLE,
  UNKNOWN: EXIT.UNKNOWN,
  NOT_IMPLEMENTED: EXIT.UNKNOWN,
  UNKNOWN_COMMAND: EXIT.USAGE,
  BAD_FLAG: EXIT.USAGE,
  BAD_AGENT_REF: EXIT.USAGE,
  AGENT_NOT_FOUND: EXIT.USAGE,
  MISSING_ATTESTOR_URL: EXIT.REMEDIABLE,
  ATTESTOR_UNREACHABLE: EXIT.REMEDIABLE,
  RPC_UNREACHABLE: EXIT.REMEDIABLE,
  WALLET_REQUIRED: EXIT.REMEDIABLE,
  PREFLIGHT_GAS: EXIT.REMEDIABLE,
  PREFLIGHT_ACK: EXIT.REMEDIABLE,
  PREFLIGHT_BALANCE: EXIT.REMEDIABLE,
  // Somebody else wrote the settings document between this command's read and
  // its write. Remediable, and the remedy is a re-run — but only after the
  // caller has looked at `details.current`, which is why this is an error and
  // not a silent retry.
  SETTINGS_CONFLICT: EXIT.REMEDIABLE,
  // The same for the agent's credential set.
  CREDENTIALS_CONFLICT: EXIT.REMEDIABLE,
  INFERENCE_KEY_REQUIRED: EXIT.REMEDIABLE,
  INFERENCE_PROVIDER_UNSUPPORTED: EXIT.REMEDIABLE,
  AGENT_NOT_READY: EXIT.REMEDIABLE,
  RUNTIME_TOO_OLD: EXIT.REMEDIABLE,
  AGENT_NOT_RUNNING: EXIT.REMEDIABLE,
  TIMEOUT: EXIT.TIMEOUT,
  AUTH_REJECTED: EXIT.AUTH,
  ACCOUNT_REFUSED: EXIT.REMEDIABLE,
  SELLER_WRONG_SELLER: EXIT.REMEDIABLE,
  SELLER_NOT_THE_PAYER: EXIT.REMEDIABLE,
  SELLER_SANDBOX_BROKER_UNAVAILABLE: EXIT.REMEDIABLE,
  GRANT_SUPERSEDED: EXIT.REMEDIABLE,
  SANDBOX_GRANT_MISSING: EXIT.REMEDIABLE,
};

/**
 * The one error type every command throws. `main.ts` is the single place that
 * turns it into an envelope (or a stderr line) + `process.exit`.
 */
export class CliError extends Error {
  /** Stable machine-readable code — the contract field scripts branch on. */
  readonly code: ErrorCode;
  /** How to fix it. For exit-3 errors this is the whole point: a command or
   *  instruction the caller (human or agent) can act on directly. */
  readonly remedy?: string;
  /** Structured extras (e.g. doctor's per-check results). Must survive the
   *  bigint-safe JSON serializer in envelope.ts. */
  readonly details?: unknown;

  constructor(code: ErrorCode, message: string, opts?: { remedy?: string; details?: unknown }) {
    super(message);
    this.name = 'CliError';
    this.code = code;
    this.remedy = opts?.remedy;
    this.details = opts?.details;
  }

  get exitCode(): number {
    return EXIT_BY_CODE[this.code];
  }
}

/** Wrap any thrown value into a CliError (unknown → exit 1). */
export function toCliError(e: unknown): CliError {
  if (e instanceof CliError) return e;
  if (e instanceof Error && (e as Error & { code?: string }).code === 'provider_binding_unsupported') {
    return new CliError('INFERENCE_PROVIDER_UNSUPPORTED', e.message, {
      remedy: 'ask the attestor operator to enable provider-bound credentials for this runtime image, then retry',
    });
  }
  return new CliError('UNKNOWN', e instanceof Error ? e.message : String(e));
}

/**
 * Where the owner reads an error: at the shell's prompt (`0g-agentdna>` or an
 * agent's session), or back in their own shell after a one-shot command. A
 * remedy names a command the owner can type THERE: `deposit 0.1` at the
 * prompt, `run \`0g-agentdna\` and type \`deposit 0.1\` there` outside it.
 * The interactive shell switches to 'shell' once it is up; errors are built
 * where they are thrown, so the surface at that moment is the one that counts.
 */
export type Surface = 'shell' | 'oneshot';
let surface: Surface = 'oneshot';
export function setSurface(s: Surface): void {
  surface = s;
}
export function currentSurface(): Surface {
  return surface;
}

/** A command that exists only inside the shell, as a remedy. */
export function shellStep(cmd: string): string {
  return surface === 'shell' ? `\`${cmd}\`` : `run \`0g-agentdna\` and type \`${cmd}\` there`;
}

/**
 * A shell command and what it is for, as a whole sentence for where the
 * owner is: at the prompt "type `retry 288` to resume it"; outside it "run
 * `0g-agentdna` and type `retry 288` there to resume it". `purpose` is a
 * verb phrase.
 */
export function shellTo(cmd: string, purpose: string): string {
  return surface === 'shell'
    ? `type \`${cmd}\` to ${purpose}`
    : `run \`0g-agentdna\` and type \`${cmd}\` there to ${purpose}`;
}

/**
 * The agent a command works on, and whether it runs in that agent's session,
 * so a message can name the next command with its id filled in. Set by the
 * cred and settings commands (one-shot, manager, session); null otherwise.
 */
let agentAtHand: { ref: string; session: boolean } | null = null;
export function setAgentAtHand(ref: string | null, session = false): void {
  agentAtHand = ref ? { ref, session } : null;
}

/** The ref of the agent a command works on, if one is at hand — messages name
 *  it in their commands; without it they end before the command. */
export function agentRefAtHand(): string | null {
  return agentAtHand?.ref ?? null;
}

/**
 * A `cred` or `settings` command for the agent at hand, as typed where the
 * owner is: `/cred ls` in its session, `cred 286 ls` at the manager,
 * `0g-agentdna cred 286 ls` outside the shell (`<agent>` when no agent is
 * at hand).
 */
export function agentCmd(kind: 'cred' | 'settings', rest = ''): string {
  const tail = rest ? ` ${rest}` : '';
  if (agentAtHand?.session) return `/${kind}${tail}`;
  const ref = agentAtHand?.ref ?? '<agent>';
  return surface === 'shell' ? `${kind} ${ref}${tail}` : `0g-agentdna ${kind} ${ref}${tail}`;
}

/** A shell-only lifecycle step (`start`, `reset`) for the agent at hand, as
 *  a whole sentence: `/reset` in its session, else shellTo's form. */
export function lifecycleTo(kind: 'start' | 'reset', purpose: string): string {
  if (agentAtHand?.session) return `type \`/${kind}\` to ${purpose}`;
  return shellTo(`${kind} ${agentAtHand?.ref ?? '<agent>'}`, purpose);
}

/** A command that exists both in the shell and as a one-shot command. */
export function cmdStep(cmd: string): string {
  return surface === 'shell' ? `\`${cmd}\`` : `\`0g-agentdna ${cmd}\``;
}

/** What a question the owner cancelled (Ctrl-C or Esc in the shell) rejects with. */
export function cancelled(): Error {
  return Object.assign(new Error('cancelled'), { code: 'CANCELLED' });
}

export function isCancelled(e: unknown): boolean {
  return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'CANCELLED';
}
