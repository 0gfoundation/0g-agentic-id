/**
 * @file update.ts
 * @description `0g-agentdna update` — self-update the CLI (it ships inside
 * the SDK npm package) to the version the connected attestor asks for.
 *
 * With an attestor URL set (AGENTIC_ATTESTOR_URL or `login`), the target is
 * the attestor's `GET /config` `cli_latest` when that is a valid version,
 * newer than the running one, and published on npm under that exact
 * version. A staged release publishes the new CLI under the `next`
 * dist-tag while `latest` stays on the version other networks run, so
 * `latest` alone would leave a testnet owner behind. Otherwise the target
 * is the npm registry's `latest`. The CLI never installs an older version.
 *
 * A development copy (git checkout / npm link — resolved path outside any
 * node_modules) is never npm-overwritten: the command reports the versions
 * and tells you to `git pull && npm run build` instead.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { CliError } from '../errors';
import { emitOk, note, print } from '../envelope';
import type { CommandContext } from '../types';

/** The legacy launcher owns the global bin links when installed through the
 *  old package's updater. Update that package so npm can replace its own links
 *  and bring along the matching AgentDNA dependency without EEXIST collisions. */
export function selfPackage(entrypoint: string | undefined = process.argv[1]): { name: string; version: string; dir: string } {
  if (entrypoint) {
    try {
      const dir = dirname(realpathSync(entrypoint));
      const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as {
        name: string; version: string; agentdnaLegacyBridge?: boolean;
      };
      if (pkg.name === '@0gfoundation/0g-agenticid-sdk' && pkg.agentdnaLegacyBridge === true) {
        return { name: pkg.name, version: pkg.version, dir };
      }
    } catch { /* regular CLI entrypoints do not sit next to a bridge manifest */ }
  }
  const dir = join(__dirname, '..', '..', '..'); // dist/cli/commands → package root
  const raw = readFileSync(join(dir, 'package.json'), 'utf8');
  const pkg = JSON.parse(raw) as { name: string; version: string };
  return { name: pkg.name, version: pkg.version, dir };
}

// MAJOR.MINOR.PATCH with an optional pre-release (semver 2.0.0 §2, §9).
// Build metadata is refused: npm drops it on publish, so such a version
// never names an installable package.
const IDENT = '(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*)';
const SEMVER = new RegExp(`^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-(${IDENT}(?:\\.${IDENT})*))?$`);

/** True for a semver version npm can install by exact version. */
export function isSemver(v: string): boolean {
  return SEMVER.test(v);
}

/** Semver precedence (§11): <0 when a is older than b, 0 equal, >0 newer.
 *  Both must pass isSemver. */
export function compareSemver(a: string, b: string): number {
  const pa = SEMVER.exec(a), pb = SEMVER.exec(b);
  if (!pa || !pb) throw new Error(`not a semver version: ${pa ? b : a}`);
  for (let i = 1; i <= 3; i++) {
    const d = Number(pa[i]) - Number(pb[i]);
    if (d !== 0) return d;
  }
  const ra = pa[4]?.split('.'), rb = pb[4]?.split('.');
  if (!ra || !rb) return ra ? -1 : rb ? 1 : 0; // a pre-release is older than its release
  for (let i = 0; i < Math.min(ra.length, rb.length); i++) {
    const x = ra[i]!, y = rb[i]!;
    const xn = /^\d+$/.test(x), yn = /^\d+$/.test(y);
    if (xn && yn) { const d = Number(x) - Number(y); if (d !== 0) return d; continue; }
    if (xn !== yn) return xn ? -1 : 1; // numeric identifiers sort first
    if (x !== y) return x < y ? -1 : 1;
  }
  return ra.length - rb.length;
}

/** What `update` compares against and would install. */
export interface UpdateTarget {
  version: string;
  /** `attestor`: the connected attestor's `cli_latest`; `npm`: the registry's `latest`. */
  source: 'attestor' | 'npm';
  /** The attestor whose `cli_latest` was taken; null when source is `npm`. */
  attestorUrl: string | null;
}

const registry = (name: string, tag: string): string =>
  `https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(tag)}`;

/** The attestor's `cli_latest` when it qualifies; otherwise why not, as one
 *  line for stderr (null when it simply is not newer — nothing to explain). */
async function attestorTarget(
  name: string, current: string, attestorUrl: string, fetchImpl: typeof fetch,
): Promise<{ version: string } | { skip: string | null }> {
  let res: Response;
  try {
    res = await fetchImpl(`${attestorUrl}/config`, { signal: AbortSignal.timeout(5000) });
  } catch (e) {
    return { skip: `${attestorUrl} did not answer (${(e as Error).message})` };
  }
  if (!res.ok) return { skip: `${attestorUrl}/config returned HTTP ${res.status}` };
  const cfg = (await res.json().catch(() => null)) as { cli_latest?: unknown } | null;
  if (!cfg || typeof cfg !== 'object') return { skip: `${attestorUrl}/config is not a JSON object` };
  const asked = typeof cfg.cli_latest === 'string' ? cfg.cli_latest.trim() : '';
  if (!asked) return { skip: `${attestorUrl} names no CLI version` };
  if (!isSemver(asked)) return { skip: `${attestorUrl} names CLI version "${asked}", which is not a valid version` };
  if (compareSemver(asked, current) <= 0) return { skip: null }; // nothing newer from the attestor
  try {
    const res = await fetchImpl(registry(name, asked));
    if (res.ok) return { version: asked };
    return { skip: `${attestorUrl} asks for ${asked}, which npm does not have (HTTP ${res.status})` };
  } catch (e) {
    return { skip: `${attestorUrl} asks for ${asked}, but npm could not be checked (${(e as Error).message})` };
  }
}

/**
 * The version to update to: the attestor's `cli_latest` when it is valid,
 * newer than `current` and on npm under `name`; else npm `latest`.
 * Exported for tests (fetch is injected; no network).
 */
export async function selectTarget(opts: {
  name: string;
  current: string;
  attestorUrl?: string;
  fetchImpl?: typeof fetch;
  notify?: (line: string) => void;
}): Promise<UpdateTarget> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const notify = opts.notify ?? note;
  if (opts.attestorUrl) {
    notify(`checking the CLI version ${opts.attestorUrl} asks for…`);
    const t = await attestorTarget(opts.name, opts.current, opts.attestorUrl, fetchImpl);
    if ('version' in t) return { version: t.version, source: 'attestor', attestorUrl: opts.attestorUrl };
    if (t.skip) notify(`${t.skip} — using npm latest`);
  }
  notify(`checking ${opts.name} against the npm registry…`);
  const res = await fetchImpl(registry(opts.name, 'latest')).catch((e: Error) => {
    throw new CliError('UNKNOWN', `npm registry unreachable: ${e.message}`, { remedy: 'check network and retry' });
  });
  if (!res.ok) {
    throw new CliError('UNKNOWN', `npm registry returned HTTP ${res.status} for ${opts.name}`, { remedy: 'retry later' });
  }
  const latest = ((await res.json()) as { version?: unknown }).version;
  if (typeof latest !== 'string' || !isSemver(latest)) {
    throw new CliError('UNKNOWN', 'npm registry response had no valid version field');
  }
  return { version: latest, source: 'npm', attestorUrl: null };
}

export async function run(ctx: CommandContext): Promise<void> {
  const self = selfPackage();
  const target = await selectTarget({ name: self.name, current: self.version, attestorUrl: ctx.env.attestorUrl });
  const latest = target.version;
  const cmp = compareSemver(self.version, latest); // <0 behind, 0 equal, >0 ahead
  const from = target.source === 'attestor' ? `the version ${target.attestorUrl} asks for` : 'npm latest';

  const dev = !self.dir.includes('node_modules');
  const report = { name: self.name, current: self.version, latest, source: target.source, attestorUrl: target.attestorUrl, updated: false, dev };
  if (cmp >= 0) {
    if (ctx.json) { emitOk(report); return; }
    if (cmp === 0) print(`up to date — ${self.name} ${self.version}`);
    else print(`up to date — running ${self.version}, newer than npm latest ${latest}`);
    return;
  }
  if (dev) {
    if (ctx.json) { emitOk(report); return; }
    print(`current ${self.version} · ${from}: ${latest}`);
    print(`this is a development copy (${self.dir}) — update it with: git pull && npm run build`);
    return;
  }
  if (ctx.json) {
    // --json is machine mode: report, don't spawn an interactive installer.
    emitOk({ ...report, remedy: `npm install -g ${self.name}@${latest}` });
    return;
  }
  print(`current ${self.version} · ${from}: ${latest} — updating…`);
  const r = spawnSync('npm', ['install', '-g', `${self.name}@${latest}`], { stdio: 'inherit' });
  if (r.status !== 0) {
    throw new CliError('UNKNOWN', `npm install -g exited with ${r.status ?? 'signal'}`, {
      remedy: `run manually: npm install -g ${self.name}@${latest} (may need elevated permissions)`,
    });
  }
  print(`updated ${self.name} ${self.version} → ${latest}`);
}
