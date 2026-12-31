/**
 * @file config.ts
 * @description Persisted CLI config so you don't re-export env vars every
 * session. Two files under the XDG config dir
 * (`$XDG_CONFIG_HOME/0g-agentdna`, default `~/.config/0g-agentdna`):
 *
 *   config.json   { attestorUrl, rpcUrl? }   — non-secret, selects the env
 *   credentials   { privateKey?, inferenceKeys? } — provider keys, chmod 0600
 *
 * The owner key is kept in its OWN file at 0600, not in config.json — the
 * standard split (gh / aws / docker do the same) so a shared or
 * world-readable config never carries the key.
 *
 * Environment variables always WIN over the files (AGENTIC_ATTESTOR_URL /
 * AGENTIC_PRIVATE_KEY / AGENTIC_RPC_URL) so CI and one-off overrides work
 * without touching disk. `readEnv` (env.ts) folds these files in as the
 * fallback layer.
 */

import { readFileSync, writeFileSync, mkdirSync, chmodSync, existsSync, renameSync, unlinkSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { CliError } from './errors';

export interface FileConfig {
  attestorUrl?: string;
  rpcUrl?: string;
  inferenceProvider?: string;
  /** `off`: new files from an agent are not saved by themselves (`/files auto off`). */
  filesAuto?: 'on' | 'off';
  /** The last way a create was paid from ('0g-account' or 'deposit') — the
   *  suggested answer of the deploy's pay question. */
  payFrom?: '0g-account' | 'deposit';
}

/** Resolve on-disk locations and move an existing legacy directory once.
 *  Renaming preserves credentials, proof tickets, downgrade pins, and modes.
 *  An existing AgentDNA directory always wins; the two stores are never merged. */
export function configPaths(env: NodeJS.ProcessEnv = process.env): { dir: string; config: string; credentials: string } {
  const base = env.XDG_CONFIG_HOME?.trim() || join(homedir(), '.config');
  const dir = join(base, '0g-agentdna');
  const legacy = join(base, '0g-agenticid');
  if (!existsSync(dir) && existsSync(legacy)) {
    try {
      renameSync(legacy, dir);
    } catch (error) {
      // Another CLI process may have completed the same migration first.
      if (!existsSync(dir)) {
        const code = (error as NodeJS.ErrnoException).code ?? 'unknown';
        throw new Error(`cannot migrate CLI config from ${legacy} to ${dir} (${code}); move the directory manually and retry`);
      }
    }
  }
  return { dir, config: join(dir, 'config.json'), credentials: join(dir, 'credentials') };
}

/** Read config.json; missing/corrupt file → empty config (never throws). */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): FileConfig {
  const { config } = configPaths(env);
  if (!existsSync(config)) return {};
  try {
    const c = JSON.parse(readFileSync(config, 'utf8')) as FileConfig;
    return {
      attestorUrl: c.attestorUrl?.replace(/\/$/, ''),
      rpcUrl: c.rpcUrl,
      inferenceProvider: c.inferenceProvider,
      filesAuto: c.filesAuto === 'on' ? 'on' : undefined,
      payFrom: c.payFrom === '0g-account' || c.payFrom === 'deposit' ? c.payFrom : undefined,
    };
  } catch {
    return {};
  }
}

/**
 * Secret-env sticky pins (issue #166): attestor URLs that have advertised
 * `secret_env_scheme` at least once, so a later absence is refused as
 * tampering instead of silently downgrading to a clear-text key — across
 * CLI invocations, not just within one process. One small file so the
 * existing config.json load/save semantics stay untouched.
 * LEGACY(model-key): the scheme seals only the request copy of a key; the
 * pins, recordSecretEnvPin and the pin move in moveRenamedAttestor go with it.
 */
export function loadSecretEnvPins(env: NodeJS.ProcessEnv = process.env): Record<string, true> {
  const file = join(configPaths(env).dir, 'secret-env-pins.json');
  if (!existsSync(file)) return {};
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as Record<string, true>;
  } catch {
    return {};
  }
}

/** Record that `attestorUrl` advertises the scheme. Best-effort: a failed
 *  write only costs persistence, never the call. */
export function recordSecretEnvPin(attestorUrl: string, env: NodeJS.ProcessEnv = process.env): void {
  try {
    const { dir } = configPaths(env);
    mkdirSync(dir, { recursive: true });
    const pins = { ...loadSecretEnvPins(env), [attestorUrl]: true as const };
    writeFileSync(join(dir, 'secret-env-pins.json'), `${JSON.stringify(pins, null, 2)}
`, { mode: 0o644 });
  } catch {
    /* best-effort */
  }
}

type CredentialMark = { epoch: number; version: number; digest?: string };

/**
 * Which model key this machine last stored for an agent and provider: the
 * stored entry's value hash and a fingerprint of the key (a hash salted with
 * the agent and provider, never the key), so storing the same key again can
 * be told apart and skipped. Not secret: one small file, 0600. A file that
 * does not parse reads as empty.
 */
export type ModelKeyMark = { valueHash: string; keyMark: string };

function modelKeyMarksPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(configPaths(env).dir, 'model-key-marks.json');
}

export function loadModelKeyMarks(env: NodeJS.ProcessEnv = process.env): Record<string, ModelKeyMark> {
  try {
    const all = JSON.parse(readFileSync(modelKeyMarksPath(env), 'utf8')) as unknown;
    if (!all || typeof all !== 'object' || Array.isArray(all)) return {};
    const out: Record<string, ModelKeyMark> = {};
    for (const [k, m] of Object.entries(all as Record<string, ModelKeyMark>)) {
      if (m && typeof m.valueHash === 'string' && typeof m.keyMark === 'string') out[k] = { valueHash: m.valueHash, keyMark: m.keyMark };
    }
    return out;
  } catch {
    return {};
  }
}

export function recordModelKeyMark(key: string, mark: ModelKeyMark, env: NodeJS.ProcessEnv = process.env): void {
  try {
    const { dir } = configPaths(env);
    mkdirSync(dir, { recursive: true });
    const marks = { ...loadModelKeyMarks(env), [key]: mark };
    const file = modelKeyMarksPath(env);
    const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(marks, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, file);
  } catch {
    /* best-effort */
  }
}

/** Where the newest credential set seen per agent is kept. */
export function credentialMarksPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(configPaths(env).dir, 'credential-marks.json');
}

/**
 * The newest credential set (ownership epoch, version, digest) this machine
 * has seen per agent, so an older one, or another at the same version, that
 * an attestor serves again is refused rather than signed anew
 * (Credentials.get). Not secret: one small file, 0644. A file that does not
 * parse reads as empty.
 */
export function loadCredentialMarks(env: NodeJS.ProcessEnv = process.env): Record<string, CredentialMark> {
  const file = credentialMarksPath(env);
  if (!existsSync(file)) return {};
  try {
    const all = JSON.parse(readFileSync(file, 'utf8')) as unknown;
    if (!all || typeof all !== 'object' || Array.isArray(all)) return {};
    const out: Record<string, CredentialMark> = {};
    for (const [k, m] of Object.entries(all as Record<string, unknown>)) {
      const c = m as CredentialMark;
      if (c && Number.isSafeInteger(c.epoch) && Number.isSafeInteger(c.version)) {
        out[k] = { epoch: c.epoch, version: c.version, ...(typeof c.digest === 'string' ? { digest: c.digest } : {}) };
      }
    }
    return out;
  } catch {
    return {};
  }
}

/**
 * Record a newer credential set for `key`, unless the file already holds a
 * newer one for it (another run may have written meanwhile). Written to a
 * temporary file and renamed, so a reader never sees half of it; two runs
 * writing at the same moment can still lose one's record, which that run
 * keeps in memory. Best-effort, as recordSecretEnvPin.
 */
export function recordCredentialMark(key: string, mark: CredentialMark, env: NodeJS.ProcessEnv = process.env): void {
  try {
    const { dir } = configPaths(env);
    mkdirSync(dir, { recursive: true });
    const marks = loadCredentialMarks(env);
    const had = marks[key];
    const later = !had || had.epoch < mark.epoch || (had.epoch === mark.epoch && (had.version < mark.version || (had.version === mark.version && !had.digest)));
    if (!later) return;
    marks[key] = { epoch: mark.epoch, version: mark.version, ...(mark.digest ? { digest: mark.digest } : {}) };
    const file = credentialMarksPath(env);
    const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(marks, null, 2)}\n`, { mode: 0o644 });
    renameSync(tmp, file);
  } catch {
    /* best-effort */
  }
}

/** Merge a patch into config.json (creating the dir), 0644. */
export function saveConfig(patch: FileConfig, env: NodeJS.ProcessEnv = process.env): void {
  const { dir, config } = configPaths(env);
  mkdirSync(dir, { recursive: true });
  const next = { ...loadConfig(env), ...patch };
  // drop empties so the file stays clean
  for (const k of Object.keys(next) as (keyof FileConfig)[]) if (!next[k]) delete next[k];
  writeFileSync(config, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o644 });
}

/** Earlier addresses of the public attestors → their current ones. Each pair
 *  is one attestor (same machine, same attested TLS key) answering under both
 *  names, so a saved earlier address keeps working; moving it lets the old
 *  name retire. */
const RENAMED_ATTESTORS = new Map<string, string>([
  ['https://agenticid.0g.ai', 'https://agentdna.0g.ai'],
  ['https://agenticid-testnet.0g.ai', 'https://agentdna-testnet.0g.ai'],
]);

/** The current address of a renamed public attestor, or undefined. */
export function renamedAttestor(url: string): string | undefined {
  return RENAMED_ATTESTORS.get(url.replace(/\/$/, '').toLowerCase());
}

/** Move a saved earlier attestor address to the current one. Its secret-env
 *  pin moves along: without it the next contact would count as a first one.
 *  Returns the move, or null when there is nothing to move or the files can't
 *  be written (the earlier address still answers, so nothing breaks). */
export function moveRenamedAttestor(env: NodeJS.ProcessEnv = process.env): { from: string; to: string } | null {
  const from = loadConfig(env).attestorUrl;
  const to = from ? renamedAttestor(from) : undefined;
  if (!from || !to) return null;
  // Pin first: a failed write then leaves the earlier address saved, never
  // the current one without its pin. LEGACY(model-key): goes with the pins.
  if (loadSecretEnvPins(env)[from]) {
    recordSecretEnvPin(to, env);
    if (!loadSecretEnvPins(env)[to]) return null;
  }
  try {
    saveConfig({ attestorUrl: to }, env);
  } catch {
    return null;
  }
  return { from, to };
}

/** Owner key and provider-scoped inference keys, stored at 0600. */
export interface Credentials {
  privateKey?: `0x${string}`;
  inferenceKeys?: Record<string, string>;
  /** Read-only compatibility with the old compute-only credential format. */
  apiKey?: string;
}

function writeCredentials(next: Credentials, env: NodeJS.ProcessEnv): void {
  const { dir, credentials } = configPaths(env);
  mkdirSync(dir, { recursive: true });
  const temporary = `${credentials}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    renameSync(temporary, credentials);
    chmodSync(credentials, 0o600);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* nothing was written */ }
    throw error;
  }
}

/** Old single API keys are compute keys. Migrate on first read, atomically. */
export function loadCredentials(env: NodeJS.ProcessEnv = process.env): Credentials {
  const { credentials } = configPaths(env);
  if (!existsSync(credentials)) return {};
  let parsed: Credentials;
  try {
    const text = readFileSync(credentials, 'utf8').trim();
    if (!text) return {};
    parsed = text.startsWith('{') ? JSON.parse(text) as Credentials : { privateKey: text as `0x${string}` };
  } catch { return {}; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  const privateKey = typeof parsed.privateKey === 'string' ? normalizeKey(parsed.privateKey) : null;
  const inferenceKeys: Record<string, string> = {};
  if (parsed.inferenceKeys && typeof parsed.inferenceKeys === 'object' && !Array.isArray(parsed.inferenceKeys)) {
    for (const [provider, value] of Object.entries(parsed.inferenceKeys)) {
      if (/^[a-z0-9][a-z0-9-]*$/.test(provider) && typeof value === 'string' && value.trim()) {
        inferenceKeys[provider] = value.trim();
      }
    }
  }
  if (typeof parsed.apiKey === 'string' && parsed.apiKey.trim() && !inferenceKeys['0g-compute']) {
    inferenceKeys['0g-compute'] = parsed.apiKey.trim();
  }
  const result: Credentials = {
    ...(privateKey ? { privateKey } : {}),
    ...(Object.keys(inferenceKeys).length ? { inferenceKeys } : {}),
  };
  // Keep corrupt/empty documents untouched. A legacy key is removed only after
  // the complete normalized replacement has been written successfully.
  if (typeof parsed.apiKey === 'string' && parsed.apiKey.trim()) writeCredentials(result, env);
  return result;
}

export function saveCredentials(patch: Credentials, env: NodeJS.ProcessEnv = process.env): void {
  const previous = loadCredentials(env);
  const inferenceKeys = { ...previous.inferenceKeys, ...patch.inferenceKeys };
  if (patch.apiKey) inferenceKeys['0g-compute'] = patch.apiKey;
  const next: Credentials = { ...previous, ...patch, ...(Object.keys(inferenceKeys).length ? { inferenceKeys } : {}) };
  delete next.apiKey;
  writeCredentials(next, env);
}

/** The owner key, or null. Normalizes on read (old CLI builds saved login
 *  input verbatim, so a pre-normalization file may hold a 0x-less key);
 *  an un-normalizable value passes through raw so the caller can name it. */
export function loadKey(env: NodeJS.ProcessEnv = process.env): `0x${string}` | null {
  const raw = loadCredentials(env).privateKey ?? null;
  if (!raw) return null;
  return normalizeKey(raw) ?? raw;
}

/** Normalize a pasted private key: trims, and prepends the 0x that wallet
 *  exports (MetaMask among them) commonly omit. Returns null if it isn't a
 *  64-hex key either way. */
export function normalizeKey(key: string): `0x${string}` | null {
  const k = key.trim();
  if (/^0x[0-9a-fA-F]{64}$/.test(k)) return k as `0x${string}`;
  if (/^[0-9a-fA-F]{64}$/.test(k)) return `0x${k}` as `0x${string}`;
  return null;
}

/** Persist the owner key (accepts 64 hex with or without the 0x prefix). */
export function saveKey(key: string, env: NodeJS.ProcessEnv = process.env): void {
  const k = normalizeKey(key);
  if (!k) throw new Error('private key must be 64 hex chars (0x prefix optional)');
  saveCredentials({ privateKey: k }, env);
}

/** No provider argument retains the old compute-only helper signature. */
export function loadApiKey(providerOrEnv: string | NodeJS.ProcessEnv = '0g-compute', env: NodeJS.ProcessEnv = process.env): string | null {
  const provider = typeof providerOrEnv === 'string' ? providerOrEnv : '0g-compute';
  const source = typeof providerOrEnv === 'string' ? env : providerOrEnv;
  return loadCredentials(source).inferenceKeys?.[provider] ?? null;
}

export function saveApiKey(apiKey: string, env?: NodeJS.ProcessEnv): void;
export function saveApiKey(provider: string, apiKey: string, env?: NodeJS.ProcessEnv): void;
export function saveApiKey(providerOrKey: string, keyOrEnv?: string | NodeJS.ProcessEnv, env: NodeJS.ProcessEnv = process.env): void {
  const provider = typeof keyOrEnv === 'string' ? providerOrKey : '0g-compute';
  const key = (typeof keyOrEnv === 'string' ? keyOrEnv : providerOrKey).trim();
  const source = typeof keyOrEnv === 'string' ? env : keyOrEnv ?? env;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(provider)) throw new Error('invalid inference provider');
  if (!key) throw new Error('api key is empty');
  saveCredentials({ inferenceKeys: { [provider]: key } }, source);
}

/**
 * A model key from the environment: `AGENTDNA_API_KEY` for the provider
 * `AGENTDNA_API_KEY_PROVIDER` names, or the legacy compute-only
 * `AGENTIC_API_KEY`. A generic `API_KEY` is never read — it belongs to
 * whatever else set it, not to this CLI. A key without its provider is
 * refused (the remedy says how to set both).
 */
export function inferenceKeyFromEnv(provider: string, env: NodeJS.ProcessEnv = process.env): string | null {
  const key = env.AGENTDNA_API_KEY?.trim();
  const binding = env.AGENTDNA_API_KEY_PROVIDER?.trim();
  if (key && !binding) {
    throw new CliError('INFERENCE_KEY_REQUIRED', 'AGENTDNA_API_KEY is set without AGENTDNA_API_KEY_PROVIDER — the CLI cannot tell which provider the key is for', {
      remedy: 'export AGENTDNA_API_KEY_PROVIDER=<provider> (e.g. openai) with it, or unset AGENTDNA_API_KEY',
    });
  }
  if (key && binding === provider) return key;
  if (provider === '0g-compute') return env.AGENTIC_API_KEY?.trim() || null;
  return null;
}
