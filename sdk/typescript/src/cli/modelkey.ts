/**
 * @file modelkey.ts
 * @description One model key per provider, wherever the owner first gives it.
 *
 * The key `login` keeps on this machine (the draft) is what every other entry
 * point offers first; a key given anywhere replaces it. Deploy, reset,
 * `cred <agent> set model` and a settings switch all ask through
 * {@link pickModelKey}, so the owner meets the same question everywhere.
 *
 * A script (stdin piped, `--json`) is asked nothing: a key it pipes in is the
 * new key, otherwise the draft is used.
 */

import { modelKeyName } from '../Credentials';
import { saveApiKey } from './config';
import { CliError } from './errors';
import { compareSemver, isSemver, precedenceVersion } from './commands/update';
import { configuredInferenceKey } from './inference';
import { resetKeyForOlderImages } from './legacy/modelKey';

/** How {@link pickModelKey} talks to whoever runs the CLI. */
export interface KeyPrompt {
  /** A person answers at a terminal. False for a script: nothing is asked. */
  interactive: boolean;
  /** The answers of an interactive prompt come from a pipe, line by line. */
  piped?: boolean;
  out(line: string): void;
  /** Read a value without echoing it; for a script, what it piped in ('' for nothing). */
  secret(prompt: string): Promise<string>;
  /** A yes/no question; Enter answers `def`. Asked only when interactive. */
  confirm(question: string, def: boolean): Promise<boolean>;
  /** The draft store; defaults to the CLI's (`login`'s) on this machine. */
  draft?: { get(provider: string): string | null; save(provider: string, key: string): void };
}

const machineDraft = {
  get: (provider: string) => configuredInferenceKey(provider),
  save: (provider: string, key: string) => saveApiKey(provider, key),
};

/**
 * The model key for `provider`: the draft when the owner takes it, or a new
 * key, which then replaces the draft. Null only when `optional` and the owner
 * gives none (an agent that starts without a model key); otherwise a missing
 * key is an error.
 */
export async function pickModelKey(provider: string, io: KeyPrompt, opts: { optional?: boolean } = {}): Promise<string | null> {
  const draft = io.draft ?? machineDraft;
  const saved = draft.get(provider);
  const keep = (key: string): string => {
    // Checked before it replaces the key on this machine: a script's stray
    // input must not.
    if (/[\u0000-\u001f\u007f]/.test(key)) {
      throw new CliError('BAD_FLAG', 'a model key is one line of printable characters', { remedy: `give the ${provider} key alone` });
    }
    draft.save(provider, key);
    if (io.interactive) io.out(`saved as your ${provider} key on this machine`);
    // An environment variable (API_KEY, AGENTDNA_API_KEY…) still wins over it.
    if (draft.get(provider) !== key) io.out(`note: an environment variable sets the ${provider} key and takes precedence over the saved one`);
    return key;
  };
  if (!io.interactive) {
    const piped = (await io.secret('')).trim();
    if (piped) return keep(piped);
    if (saved) return saved;
    if (opts.optional) return null;
    throw missing(provider);
  }
  if (saved && await io.confirm(`use the ${provider} key saved on this machine?`, true)) return saved;
  const typed = (await io.secret(`${provider} model key (${opts.optional ? 'Enter: none for now, ' : ''}Ctrl-C cancels): `)).trim();
  if (typed) return keep(typed);
  if (opts.optional) return null;
  throw missing(provider);
}

/**
 * Whether an agent may be created or reset with no model key: on 0g-compute
 * it starts without one (its model calls fail until one is set). On another
 * provider sealed refuses a key it lacks.
 */
export function mayGoKeyless(provider: string): boolean {
  return provider === '0g-compute';
}

/**
 * The model key a reset takes.
 *
 * The credential set holding the provider's key: the new container gets it
 * from the set (older images: cli/legacy/modelKey.ts). Otherwise the owner is
 * asked as everywhere (see mayGoKeyless for skipping). LEGACY(model-key):
 * `keepStoredModelKey` in the result goes with the older images.
 */
export async function resetModelKey(
  cred: { get(sealId: `0x${string}`): Promise<{ definitions: Array<{ name: string }> }> },
  sealId: `0x${string}`,
  provider: string,
  io: KeyPrompt,
  imagesReadTheSet = false,
): Promise<{ apiKey?: string; keepStoredModelKey: boolean }> {
  const name = modelKeyName(provider);
  const cur = await cred.get(sealId).catch(() => undefined);
  if (cur?.definitions.some((d) => d.name === name)) {
    const saved = (io.draft ?? machineDraft).get(provider);
    const mayBePiped = !!io.piped && !saved;
    if (imagesReadTheSet && !mayBePiped) {
      io.out(`the agent uses ${name} from cred (cred <agent> set model changes it)`);
      return { keepStoredModelKey: true };
    }
    return resetKeyForOlderImages(provider, name, saved, io.out, () => pickModelKey(provider, io, { optional: true }));
  }
  const key = await pickModelKey(provider, io, { optional: mayGoKeyless(provider) });
  return { apiKey: key ?? undefined, keepStoredModelKey: false };
}

export async function imagesReadTheSet(ag: { attestorConfig(): Promise<{ attestor_version?: string }> }): Promise<boolean> {
  const version = await ag.attestorConfig().then((cfg) => cfg.attestor_version, () => undefined);
  if (typeof version !== 'string') return false;
  const release = precedenceVersion(version);
  return isSemver(release) && compareSemver(release, '0.6.0') >= 0;
}

function missing(provider: string): CliError {
  return new CliError('INFERENCE_KEY_REQUIRED', `no ${provider} model key`, {
    remedy: `give one at the prompt, pipe it in, or save it with login ${provider}`,
  });
}

/** The prompt of a REPL: questions through `ask`, secrets through `secret`. */
export function replKeyPrompt(ask: (q: string) => Promise<string>, secret: (p: string) => Promise<string>, out: (line: string) => void): KeyPrompt {
  return {
    interactive: true,
    piped: !process.stdin.isTTY,
    out,
    secret,
    confirm: async (question, def) => {
      const a = (await ask(`${question} [${def ? 'Y/n' : 'y/N'}] `)).trim().toLowerCase();
      return a ? a.startsWith('y') : def;
    },
  };
}
