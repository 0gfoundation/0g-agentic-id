/**
 * @file credentials.ts
 * @description The owner's credentials for one agent, as the CLI speaks them:
 * the `key=value` grammar of `cred <agent> set`, the rendering of a stored
 * set, of pending requests and of the audit log, and {@link credOp}, the one
 * operation `0g-agentdna cred`, the REPL's `cred <id>` and the session's
 * `/cred` all run — so the three can never drift.
 *
 * A value is never an argument: it is read from stdin (piped) or typed at a
 * prompt that does not echo it, so it stays out of shell history and process
 * listings. The SDK seals it to the agent before anything leaves the machine.
 */

import { keccak256, toBytes, type Hash } from 'viem';
import type { AgenticID } from '../AgenticID';
import {
  CredentialsConflictError,
  definitionOf,
  inputOf,
  MODEL_KEY_PREFIX,
  modelKeyName,
  type ModelKeyInUse,
  type CredentialMCP,
  type CredentialBrowser,
  MAX_WEB_LOGIN_SITES,
  webLoginSite,
  type CredentialSigner,
  type CredentialDefinition,
  type CredentialInput,
  type CredentialPosition,
  type PendingCredentialRequest,
  type TokenRequestTemplate,
  type HeldCredentialSet,
} from '../Credentials';
import { agentCmd, cancelled, CliError, isCancelled, lifecycleTo } from './errors';
import { pickModelKey, type KeyPrompt } from './modelkey';
import { createInterface } from 'node:readline';
import { emitOk } from './envelope';
import { loadModelKeyMarks, recordModelKeyMark } from './config';
import { defaultLocalLogin, endLogin, filterLoginState, findBrowser, type LocalLogin } from './localBrowser';

/** The keys `cred <agent> set <name>` takes. */
export const CRED_KEYS = [
  'preset', 'host', 'header', 'basic', 'query', 'body', 'path', 'use', 'signer', 'token', 'writeback', 'reveal', 'expires', 'desc',
  'token_url', 'client_id', 'client_secret', 'scope', 'api_host',
] as const;

const WEB_SET_USAGE = 'cred <agent> set <name> site=<domain>[,<domain>…] [desc=…] [expires=<YYYY-MM-DD|unix>]';
const WEB_CONNECT_USAGE = 'cred <agent> connect <name> site=<domain>[,<domain>…] [remote=yes]   (a web login already defined: just its name)';
const SET_USAGE =
  "cred <agent> set <name> [preset=<name>] [host=a.example,b.example] [header='Authorization: Bearer {v}'] [basic=<user>] [query=<param>] [body=<field>] [path=yes] [use=inject|token_only|sign] [signer=<json>] [token=<json>] [writeback=yes|no] [reveal=yes|no] [expires=<YYYY-MM-DD|unix>] [desc=…]";

/** The token-request presets: OAuth 2.0 refresh (RFC 6749 §6) and client credentials (§4.4). */
const OAUTH2_PRESETS = ['oauth2-refresh', 'oauth2-client'] as const;
type OAuth2Preset = (typeof OAUTH2_PRESETS)[number];

const OAUTH2_USAGE =
  'cred <agent> set <name> preset=oauth2-refresh|oauth2-client token_url=https://… client_id=… api_host=api.example [client_secret=<entry>] [scope=…]';

const MODEL_USAGE = 'cred <agent> set model [provider=<id>]';

export const CRED_USAGE = `usage:
  cred <agent>                         list the agent's credentials (never values)
  ${SET_USAGE}
                                       add or change one; the value is read from stdin or a prompt that does not echo
  ${OAUTH2_USAGE}
                                       a refresh token (oauth2-refresh) or a client secret (oauth2-client) that sealed
                                       trades for access tokens; the agent uses [[credential:derived:<name>]] on api_host
  cred presets                         the presets, and where to create each key
  cred <agent> rm <name>               remove one (revoke it at its provider as well)
  ${MODEL_USAGE}
                                       the agent's model key for a provider (default: the one its settings use);
                                       the settings choose which provider's key is used, so keys for several may be kept
  cred <agent> rm model [provider=<id>]
                                       remove a model key
  cred <agent> connect <name> [<mcp-url>] [client_id=… client_secret_entry=… scope=a,b]
                                       connect an MCP server to the agent (you log in through a link); sealed keeps the tokens
  ${WEB_CONNECT_USAGE}
                                       log the agent in to these sites with your own account (a web login: its browser
                                       keeps the login across restarts): a browser opens on this computer with a new
                                       empty profile, you log in there and press Enter; the agent gets the login, never
                                       the password. remote=yes, or no browser here: log in in the agent's own browser
                                       on its standby page and press Done. (An agent that logs in with its own account
                                       asks for a web login itself: approve it.)
  cred <agent> disconnect <name>       revoke that connection at the server (when it offers that) and remove it;
                                       for a web login, the agent's browser forgets the login
  cred <agent> reveal <name> on|off    let the agent read the value itself without asking each time
  cred <agent> pending                 requests waiting for you
  cred <agent> approve [<id>]          approve one request once (an id prefix; none when only one waits)
  cred <agent> deny [<id>]             refuse one request
  cred <agent> log [n]                 what the agent did with its credentials (last n, default 50)
  cred pending                         pending counts across every agent you own
  cred notify [<email>|off]            where you are emailed when an agent waits for you`;

/** One preset: where a provider takes its key, and how to make a narrow one. */
export interface CredPreset {
  hosts: string[];
  positions: CredentialPosition[];
  description: string;
  /** Where the owner creates the key. */
  create: string;
  /** The provider's advice for the narrowest key, and headers the agent adds itself. */
  tip: string;
}

const BEARER: CredentialPosition = { kind: 'header', name: 'Authorization', template: 'Bearer {v}' };

/**
 * Where common providers take their key: each provider's documented hosts
 * and headers (checked 2026-11), and for git hosts the Basic username that
 * goes with a token as the password.
 */
export const CRED_PRESETS: Record<string, CredPreset> = {
  '0g-compute': {
    hosts: ['router-api.0g.ai'],
    positions: [BEARER],
    description: '0G Compute router API key',
    create: 'https://pc.0g.ai/dashboard/api-keys',
    tip: 'for tool calls to the router; use set model provider=0g-compute for the agent\'s inference key',
  },
  github: {
    hosts: ['api.github.com', 'uploads.github.com', 'github.com'],
    // GitHub does not use the Basic username to authenticate a token, but it must not be empty.
    positions: [BEARER, { kind: 'basic', username: 'x-access-token' }],
    description: 'GitHub token (REST API and git over HTTPS)',
    create: 'https://github.com/settings/personal-access-tokens/new',
    tip: 'a fine-grained token, limited to the repositories and permissions the agent needs; git uses it with no setup',
  },
  gitlab: {
    hosts: ['gitlab.com'],
    positions: [{ kind: 'header', name: 'PRIVATE-TOKEN', template: '{v}' }, BEARER, { kind: 'basic', username: 'oauth2' }],
    description: 'GitLab token (REST API and git over HTTPS)',
    create: 'https://gitlab.com/-/user_settings/personal_access_tokens',
    tip: 'a fine-grained token, or the narrowest scopes (read_api, read_repository, write_repository); for one project, a project access token',
  },
  huggingface: {
    hosts: ['huggingface.co', 'router.huggingface.co'],
    positions: [BEARER],
    description: 'Hugging Face token',
    create: 'https://huggingface.co/settings/tokens',
    tip: 'a fine-grained token; the read role if the agent only reads',
  },
  slack: {
    hosts: ['slack.com'],
    positions: [BEARER],
    description: 'Slack bot token',
    create: 'https://api.slack.com/apps',
    tip: 'an app with only the bot scopes it needs, installed to the workspace; the bot token (xoxb-) is under OAuth & Permissions',
  },
  stripe: {
    hosts: ['api.stripe.com'],
    positions: [BEARER],
    description: 'Stripe API key',
    create: 'https://dashboard.stripe.com/apikeys',
    tip: 'a restricted key (rk_) allowing only the resources it needs',
  },
  gemini: {
    hosts: ['generativelanguage.googleapis.com'],
    positions: [{ kind: 'header', name: 'x-goog-api-key', template: '{v}' }, BEARER],
    description: 'Google Gemini API key',
    create: 'https://aistudio.google.com/apikey',
    tip: 'AI Studio keys are restricted to the Gemini API by default',
  },
  openai: {
    hosts: ['api.openai.com'],
    positions: [BEARER],
    description: 'OpenAI API key',
    create: 'https://platform.openai.com/settings/organization/api-keys',
    tip: 'a key for a project of its own, with only the permissions it needs',
  },
  anthropic: {
    hosts: ['api.anthropic.com'],
    positions: [BEARER, { kind: 'header', name: 'x-api-key', template: '{v}' }],
    description: 'Anthropic API key',
    create: 'https://platform.claude.com/settings/keys',
    tip: 'a key scoped to one workspace, with an expiry; requests also need anthropic-version, which the agent adds',
  },
  openrouter: {
    hosts: ['openrouter.ai'],
    positions: [BEARER],
    description: 'OpenRouter API key',
    create: 'https://openrouter.ai/settings/keys',
    tip: 'set a credit limit on the key',
  },
  deepseek: {
    hosts: ['api.deepseek.com'],
    positions: [BEARER, { kind: 'header', name: 'x-api-key', template: '{v}' }],
    description: 'DeepSeek API key',
    create: 'https://platform.deepseek.com/api_keys',
    tip: 'a key for the agent alone, so you can revoke it on its own',
  },
  npm: {
    hosts: ['registry.npmjs.org'],
    positions: [BEARER],
    description: 'npm registry token',
    create: 'npmjs.com → your avatar → Access Tokens',
    tip: 'a granular token: read-only unless it publishes, limited to its packages, with an expiry',
  },
  notion: {
    hosts: ['api.notion.com'],
    positions: [BEARER],
    description: 'Notion integration token',
    create: 'https://app.notion.com/developers/connections',
    tip: 'share only the pages it needs (child pages inherit access); requests also need Notion-Version, which the agent adds',
  },
};

/** `cred presets`: every preset, where to create its key, and the OAuth 2.0 ones. */
export function renderPresets(): string[] {
  const lines: string[] = [];
  for (const [name, p] of Object.entries(CRED_PRESETS)) {
    lines.push(`${name.padEnd(12)} ${p.description}`);
    lines.push(`${''.padEnd(12)} ${p.hosts.join(', ')} — ${p.positions.map(positionText).join(' · ')}`);
    lines.push(`${''.padEnd(12)} create: ${p.create}`);
    lines.push(`${''.padEnd(12)} ${p.tip}`);
  }
  lines.push(`oauth2-refresh  a refresh token sealed trades for access tokens (it rotates and is written back)`);
  lines.push(`oauth2-client   a client secret sealed trades for access tokens (client credentials)`);
  lines.push(`                ${OAUTH2_USAGE}`);
  return lines;
}

const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const FORBIDDEN_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'cookie']);

function usage(message: string, remedy = SET_USAGE): CliError {
  return new CliError('BAD_FLAG', message, { remedy });
}

const CONNECT_USAGE = 'cred <agent> connect <name> [<mcp-url>] [client_id=… client_secret_entry=… scope=a,b]   (a connection already defined: just its name)';

/** `site=a.com,b.com` → the sites, checked as sealed checks them. */
function parseSites(raw: string, remedy: string): string[] {
  const sites = raw.split(',').map((x) => x.trim()).filter(Boolean);
  const out = sites.map((x) => webLoginSite(x));
  const bad = sites.filter((_, i) => !out[i]);
  if (!sites.length || bad.length) throw usage(`site= takes domain names such as supabase.com${bad.length ? `, not "${bad.join(', ')}"` : ''}`, remedy);
  const uniq = [...new Set(out as string[])];
  if (uniq.length > MAX_WEB_LOGIN_SITES) throw usage(`a web login names at most ${MAX_WEB_LOGIN_SITES} sites`, remedy);
  return uniq;
}

/** A web login's options: site=, desc=, expires=. */
function parseWebArgs(args: string[], remedy: string, base?: CredentialInput): CredentialInput & { browser: CredentialBrowser } {
  let sites = base?.browser?.sites;
  let description = base?.description;
  let expiresAt = base?.expiresAt;
  for (const arg of args) {
    const [k, v = ''] = arg.split(/=(.*)/s);
    if (k === 'site') sites = parseSites(v, remedy);
    else if (k === 'desc') description = v || undefined;
    else if (k === 'expires') expiresAt = v ? parseExpiry(v) : undefined;
    else throw usage(`a web login takes site=, desc= and expires=, not "${arg}"`, remedy);
  }
  if (!sites?.length) throw usage('a web login needs site=<domain>', remedy);
  return { name: base?.name ?? '', hosts: [], positions: [], browser: { sites }, description: description ?? `Web login: ${sites.join(', ')}`, expiresAt };
}

function yesNo(key: string, raw: string): boolean {
  if (/^(yes|on|true|1)$/i.test(raw)) return true;
  if (/^(no|off|false|0)$/i.test(raw)) return false;
  throw usage(`${key}= takes yes or no, not "${raw}"`);
}

/** `YYYY-MM-DD` (UTC midnight) or Unix seconds → Unix seconds. */
function parseExpiry(raw: string): number {
  if (/^\d+$/.test(raw)) return Number(raw);
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    const ms = Date.parse(`${raw}T00:00:00Z`);
    if (!Number.isNaN(ms)) return Math.floor(ms / 1000);
  }
  throw usage(`expires= takes YYYY-MM-DD or Unix seconds, not "${raw}"`);
}

/** What the `k=v` assignments of one `set` say, before it meets the stored entry. */
export interface CredPatch {
  hosts?: string[];
  positions?: CredentialPosition[];
  use?: 'inject' | 'token_only' | 'sign';
  signer?: CredentialSigner;
  allowReveal?: boolean;
  /** null clears it. */
  expiresAt?: number | null;
  description?: string | null;
  /** A preset's description, used when the entry has none. */
  presetDescription?: string;
  /** The preset named, for its creation hint. */
  preset?: string;
  tokenRequest?: TokenRequestTemplate;
  writeback?: boolean;
  /** An OAuth 2.0 preset and its parameters, turned into a token request by {@link applyCredPatch}. */
  oauth2?: { preset?: OAuth2Preset; tokenUrl?: string; clientId?: string; clientSecretEntry?: string; scope?: string; apiHosts?: string[] };
}

/** Parse the assignments of `set <name> k=v …`. Usage errors only; no I/O. */
export function parseCredArgs(args: string[]): CredPatch {
  const out: CredPatch = {};
  const add = <K extends 'hosts' | 'positions'>(k: K, v: NonNullable<CredPatch[K]>) => {
    out[k] = [...(out[k] ?? []), ...v] as CredPatch[K];
  };
  for (const arg of args) {
    const eq = arg.indexOf('=');
    const key = eq > 0 ? arg.slice(0, eq) : arg;
    const raw = eq > 0 ? arg.slice(eq + 1) : '';
    switch (key) {
      case 'preset': {
        if ((OAUTH2_PRESETS as readonly string[]).includes(raw)) {
          out.oauth2 = { ...out.oauth2, preset: raw as OAuth2Preset };
          break;
        }
        const p = CRED_PRESETS[raw];
        if (!p) throw usage(`unknown preset "${raw}" (known: ${[...Object.keys(CRED_PRESETS), ...OAUTH2_PRESETS].join(', ')})`);
        add('hosts', p.hosts);
        add('positions', p.positions);
        out.presetDescription ??= p.description;
        out.preset ??= raw;
        break;
      }
      case 'host':
        for (const h of raw.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean)) {
          if (!/^[a-z0-9.-]+(:\d+)?$/.test(h)) throw usage(`not a host: "${h}"`);
          add('hosts', [h]);
        }
        break;
      case 'header': {
        const colon = raw.indexOf(':');
        const hname = colon > 0 ? raw.slice(0, colon).trim() : '';
        const template = colon > 0 ? raw.slice(colon + 1).trim() : '';
        if (!hname || template.split('{v}').length !== 2) {
          throw usage(`header= takes 'Name: template' with one {v}, e.g. header='Authorization: Bearer {v}'`);
        }
        if (FORBIDDEN_HEADERS.has(hname.toLowerCase()) || hname.toLowerCase().startsWith('proxy-')) {
          throw usage(`header ${hname} may not carry a credential`);
        }
        add('positions', [{ kind: 'header', name: hname, template }]);
        break;
      }
      case 'basic':
        if (!raw || raw.includes(':')) throw usage('basic= takes the fixed username (no colon); the value is the password');
        add('positions', [{ kind: 'basic', username: raw }]);
        break;
      case 'query':
        if (!raw) throw usage('query= takes the parameter name');
        add('positions', [{ kind: 'query', param: raw }]);
        break;
      case 'body':
        if (!raw) throw usage('body= takes the top-level JSON or form field');
        add('positions', [{ kind: 'body', field: raw }]);
        break;
      case 'path':
        if (eq < 0 || yesNo('path', raw)) add('positions', [{ kind: 'path' }]);
        break;
      case 'use':
        if (raw !== 'inject' && raw !== 'token_only' && raw !== 'sign') throw usage(`use= takes inject, token_only or sign, not "${raw}"`);
        out.use = raw;
        break;
      case 'signer': {
        let v: unknown;
        try {
          v = JSON.parse(raw);
        } catch {
          throw usage(`signer= takes JSON, e.g. signer='{"method":"sigv4","access_key_id":"AKIA…","region":"us-east-1","service":"s3"}'`);
        }
        const m = (v as { method?: unknown })?.method;
        if (m !== 'sigv4' && m !== 'hmac' && m !== 'jwt' && m !== 'wallet') throw usage('signer method is sigv4, hmac, jwt or wallet');
        out.signer = v as CredentialSigner;
        break;
      }
      case 'token': {
        let v: unknown;
        try {
          v = JSON.parse(raw);
        } catch {
          throw usage(`token= takes the token request as JSON: {"url","encoding","fields","take",…}`);
        }
        out.tokenRequest = checkTokenRequest(v);
        break;
      }
      case 'writeback':
        out.writeback = yesNo('writeback', raw);
        break;
      case 'token_url':
      case 'client_id':
      case 'client_secret':
      case 'scope':
      case 'api_host': {
        if (!raw) throw usage(`${key}= takes a value`);
        const o = (out.oauth2 ??= {});
        if (key === 'token_url') o.tokenUrl = raw;
        else if (key === 'client_id') o.clientId = raw;
        else if (key === 'client_secret') o.clientSecretEntry = checkCredName(raw);
        else if (key === 'scope') o.scope = raw;
        else {
          for (const h of raw.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean)) {
            if (!/^[a-z0-9.-]+(:\d+)?$/.test(h)) throw usage(`not a host: "${h}"`);
            o.apiHosts = [...(o.apiHosts ?? []), h];
          }
        }
        break;
      }
      case 'reveal':
        out.allowReveal = yesNo('reveal', raw);
        break;
      case 'expires':
        out.expiresAt = raw ? parseExpiry(raw) : null;
        break;
      case 'desc':
        out.description = raw || null;
        break;
      default:
        throw usage(`unknown key "${key}" (keys: ${CRED_KEYS.join(', ')})`);
    }
  }
  return out;
}

/** The shape sealed requires of a token request (sealed/internal/credentials), checked before anything is signed. */
function checkTokenRequest(v: unknown): TokenRequestTemplate {
  const t = v as Partial<TokenRequestTemplate> | null;
  let url: URL | undefined;
  try {
    url = typeof t?.url === 'string' ? new URL(t.url) : undefined;
  } catch {
    url = undefined;
  }
  if (!t || !url || url.protocol !== 'https:') throw usage('token= needs "url", an https token endpoint');
  if (t.encoding !== undefined && t.encoding !== 'form' && t.encoding !== 'json') throw usage('token= "encoding" is form or json');
  if (!t.fields || typeof t.fields !== 'object' || Object.values(t.fields).some((x) => typeof x !== 'string')) {
    throw usage('token= needs "fields": an object of field → template ({v} is this value, {cred:<name>} another entry)');
  }
  if (!Array.isArray(t.take) || !t.take.length || t.take.some((x) => !x || typeof x.field !== 'string' || !Array.isArray(x.hosts) || !Array.isArray(x.positions))) {
    throw usage('token= needs "take": [{ "field", "name"?, "hosts", "positions", "expires_in_field"? }, …]');
  }
  return t as TokenRequestTemplate;
}

/** The token request an OAuth 2.0 preset stands for. */
function oauth2Template(name: string, o: NonNullable<CredPatch['oauth2']>): { use: 'token_only'; writeback: boolean; tokenRequest: TokenRequestTemplate } {
  if (!o.preset) throw usage(`token_url=, client_id=, client_secret=, scope= and api_host= go with preset=oauth2-refresh or preset=oauth2-client`);
  let url: URL | undefined;
  try {
    url = o.tokenUrl ? new URL(o.tokenUrl) : undefined;
  } catch {
    url = undefined;
  }
  if (!url || url.protocol !== 'https:') throw new CliError('BAD_FLAG', `${o.preset} needs token_url=, the provider's https token endpoint`, { remedy: OAUTH2_USAGE });
  if (!o.clientId) throw new CliError('BAD_FLAG', `${o.preset} needs client_id=`, { remedy: OAUTH2_USAGE });
  if (!o.apiHosts?.length) throw new CliError('BAD_FLAG', `${o.preset} needs api_host=, where the agent uses the access token`, { remedy: OAUTH2_USAGE });
  const refresh = o.preset === 'oauth2-refresh';
  if (!refresh && o.clientSecretEntry) throw new CliError('BAD_FLAG', 'with oauth2-client the value you enter is the client secret; drop client_secret=', { remedy: OAUTH2_USAGE });
  const fields: Record<string, string> = refresh
    ? { grant_type: 'refresh_token', refresh_token: '{v}', client_id: o.clientId }
    : { grant_type: 'client_credentials', client_id: o.clientId, client_secret: '{v}' };
  if (o.clientSecretEntry) fields.client_secret = `{cred:${o.clientSecretEntry}}`;
  if (o.scope) fields.scope = o.scope;
  return {
    use: 'token_only',
    // A provider that rotates refresh tokens retires the old one at once:
    // the new one must outlive a restart.
    writeback: refresh,
    tokenRequest: {
      url: o.tokenUrl!,
      encoding: 'form',
      fields,
      // A scope the owner sets is fixed; with none, the agent may ask for one.
      params: o.scope ? [] : ['scope'],
      take: [{ field: 'access_token', name, hosts: o.apiHosts, positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }], expires_in_field: 'expires_in' }],
      ...(refresh ? { rotate_field: 'refresh_token' } : {}),
    },
  };
}

/** Check a name against the placeholder grammar sealed enforces; remedy is the usage shown when it fails. */
export function checkCredName(name: string | undefined, remedy = SET_USAGE): string {
  if (!name || !NAME_RE.test(name)) {
    throw usage(name ? `not a credential name: "${name}" (lowercase letters, digits, . _ -; up to 63)` : 'missing <name>', remedy);
  }
  return name;
}

/**
 * The entry a patch describes. With `base` (the stored entry of that name)
 * the patch changes it: `host=` replaces the hosts, any position key replaces
 * the positions, everything else is kept.
 */
export function applyCredPatch(name: string, patch: CredPatch, base?: CredentialInput): CredentialInput {
  const out: CredentialInput = base ? { ...base, name } : { name, hosts: [], positions: [] };
  if (patch.hosts) out.hosts = [...new Set(patch.hosts)];
  if (patch.positions) out.positions = patch.positions;
  if (patch.use) out.use = patch.use;
  if (patch.signer) out.signer = patch.signer;
  if (patch.oauth2) {
    if (patch.tokenRequest) throw usage('give either token= or an oauth2 preset, not both');
    const t = oauth2Template(name, patch.oauth2);
    out.use = t.use;
    out.writeback = t.writeback;
    out.tokenRequest = t.tokenRequest;
  }
  if (patch.tokenRequest) out.tokenRequest = patch.tokenRequest;
  if (patch.writeback !== undefined) out.writeback = patch.writeback;
  if (patch.allowReveal !== undefined) out.allowReveal = patch.allowReveal;
  if (patch.expiresAt === null) delete out.expiresAt;
  else if (patch.expiresAt !== undefined) out.expiresAt = patch.expiresAt;
  if (patch.description === null) delete out.description;
  else if (patch.description !== undefined) out.description = patch.description;
  if (!out.description && patch.presetDescription) out.description = patch.presetDescription;
  const use = out.use ?? 'inject';
  if (use !== 'sign') delete out.signer;
  if (use === 'sign' && !out.signer) throw usage(`${name} with use=sign needs signer=<json>`);
  const method = out.signer?.method;
  const needsHosts = use === 'inject' || method === 'sigv4' || method === 'hmac' || method === 'jwt';
  const needsPositions = use === 'inject' || method === 'jwt';
  if (needsHosts && !out.hosts.length) throw usage(`${name} needs at least one host= (or a preset=)`);
  if (needsPositions && !out.positions.length) throw usage(`${name} needs a position: header=, basic=, query=, body= or path=yes (or a preset=)`);
  return out;
}

function positionText(p: CredentialPosition): string {
  switch (p.kind) {
    case 'header': return `header ${p.name}: ${p.template}`;
    case 'basic': return `basic ${p.username}:{v}`;
    case 'query': return `query ${p.param}={v}`;
    case 'path': return 'path';
    case 'body': return `body ${p.field}`;
  }
}

function dateText(unix: number): string {
  return new Date(unix * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

/** A login entry's state as the running agent has it; null when the agent cannot be asked. */
export type LoginStates = Record<string, { loggedInAt?: number; awaiting?: boolean; savedBy?: string; loginEnded?: string; renewedAt?: number }> | null;

/**
 * What the running agent says about its model key: `null` when it cannot be
 * asked (not running), `old` when its image predates model keys in the set.
 */
export type ModelKeyState = ModelKeyInUse | null | 'old';

/**
 * One block per credential the agent uses (what it is for, where it may go,
 * how it may be used), then the model keys, which sealed uses itself. With
 * `model` (what the running agent says), which model key is in use.
 */
export function renderCredentials(defs: CredentialDefinition[], version: number, logins?: LoginStates, model?: ModelKeyState, others: HeldCredentialSet[] = []): string[] {
  const keys = defs.filter((d) => d.inference);
  const forAgent = defs.filter((d) => !d.inference);
  // The set's version is the compare-and-swap counter: --json carries it;
  // the owner reads the entries.
  void version;
  const lines: string[] = forAgent.length || keys.length ? [] : ['no credentials'];
  for (const d of forAgent) {
    if (lines.length) lines.push('');
    if (d.browser) {
      lines.push(`${d.name}  →  web login${d.description ? `   ${d.description}` : ''}`);
      lines.push(`  sites      ${d.browser.sites.join(', ')}`);
      if (d.expires_at) lines.push(`  expires ${dateText(d.expires_at)}`);
      if (logins !== undefined) {
        const st = logins?.[d.name];
        lines.push(`  logged in  ${
          logins === null ? 'unknown — the agent is not running'
            : st?.loggedInAt ? `${dateText(st.loggedInAt)}${st.savedBy === 'owner' ? ' (by you)' : st.savedBy === 'agent' ? ' (saved by the agent)' : ''}${st.renewedAt ? `; renewed by the agent's browser ${dateText(st.renewedAt)}` : ''}`
              : `not yet — the agent saves its own login, or ${agentCmd('cred', `connect ${d.name}`)}${st?.loginEnded ? ` (your last login there: ${st.loginEnded})` : ''}`
        }`);
      }
      continue;
    }
    lines.push(`${d.name}  →  [[credential:${d.name}]]${d.description ? `   ${d.description}` : ''}`);
    lines.push(`  hosts      ${d.hosts.join(', ') || '—'}`);
    lines.push(`  positions  ${d.positions.map(positionText).join(' · ') || '—'}`);
    const flags = [
      d.use !== 'inject' ? `use ${d.use}` : '',
      d.signer ? `signs ${d.signer.method}${d.signer.method === 'sigv4' ? ` (${d.signer.access_key_id}, ${d.signer.region}/${d.signer.service})` : ''}` : '',
      d.allow_reveal ? 'reveal allowed' : '',
      d.writeback ? 'writeback' : '',
      d.token_request ? `token request → ${d.token_request.url}${d.token_request.rotate_field ? ' (rotates)' : ''}` : '',
      d.expires_at ? `expires ${dateText(d.expires_at)}` : '',
    ].filter(Boolean);
    if (flags.length) lines.push(`  ${flags.join(' · ')}`);
    if (d.mcp && logins !== undefined) {
      const st = logins?.[d.name];
      lines.push(`  connected  ${
        logins === null ? 'unknown — the agent is not running'
          : st?.loggedInAt ? dateText(st.loggedInAt)
            : `not yet — ${agentCmd('cred', `connect ${d.name}`)}`
      }`);
    }
    for (const t of d.token_request?.take ?? []) {
      const derived = derivedName(d.name, t);
      lines.push(`  gives      [[credential:${derived}]] on ${t.hosts.join(', ') || '—'} (${t.positions.map(positionText).join(' · ') || '—'})`);
    }
  }
  if (keys.length || model !== undefined) lines.push(...renderModelKeys(keys, model).slice(lines.length ? 0 : 1));
  if (others.length && lines[0] === 'no credentials') lines.shift();
  const mine = new Set(defs.map((d) => d.name));
  for (const o of others) {
    try {
      lines.push(...renderHeldSet(o, mine, model));
    } catch {
      lines.push('', 'a set another holder keeps on the agent could not be shown');
    }
  }
  return lines;
}

function keyInUse(d: CredentialDefinition, model: ModelKeyState | undefined): boolean {
  return providerKeyInUse(d.inference?.provider, d.value_hash, model);
}

function providerKeyInUse(provider: unknown, valueHash: unknown, model: ModelKeyState | undefined): boolean {
  const inUse = model && model !== 'old' ? model : undefined;
  if (!inUse || inUse.source !== 'credentials' || typeof provider !== 'string' || inUse.provider !== provider) return false;
  const used = typeof inUse.value_hash === 'string' ? inUse.value_hash : '';
  const held = typeof valueHash === 'string' ? valueHash : '';
  return !used || !held || used.toLowerCase() === held.toLowerCase();
}

const objectOf = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : undefined;
const stringsOf = (v: unknown): string[] | undefined =>
  Array.isArray(v) && v.every((x) => typeof x === 'string') ? v as string[] : undefined;

function heldEntryLine(raw: unknown, width: number, mine: Set<string>, model: ModelKeyState | undefined): string {
  const d = objectOf(raw);
  const name = typeof d?.name === 'string' ? d.name : undefined;
  const shown = printable(name ?? '?').padEnd(width);
  const malformed = `  ${shown}  malformed entry: not shown`;
  if (!d || name === undefined) return malformed;
  const shadowed = mine.has(name) ? '   not used: your entry of this name stands' : '';
  if (d.inference !== undefined) {
    const provider = objectOf(d.inference)?.provider;
    if (typeof provider !== 'string') return malformed;
    return `  ${shown}  model key ${printable(provider)}${providerKeyInUse(provider, d.value_hash, model) ? ', in use' : ''}${shadowed}`;
  }
  if (d.browser !== undefined) {
    const sites = stringsOf(objectOf(d.browser)?.sites);
    if (!sites) return malformed;
    return `  ${shown}  web login · ${sites.map(printable).join(', ') || '—'}${shadowed}`;
  }
  const hosts = stringsOf(d.hosts);
  if (!hosts) return malformed;
  return `  ${shown}  [[credential:${printable(name)}]] · ${hosts.map(printable).join(', ') || '—'}${shadowed}`;
}

function renderHeldSet(o: HeldCredentialSet, mine: Set<string>, model: ModelKeyState | undefined): string[] {
  const lines = ['', `held by ${printable(o.holder)} (read-only: only its holder changes these)${o.verified ? '' : ` — not verified: ${printable(o.why ?? '')}`}`];
  const defs: unknown[] = Array.isArray(o.definitions) ? o.definitions : [];
  if (!defs.length) lines.push('  no credentials');
  const width = Math.max(0, ...defs.map((d) => {
    const name = objectOf(d)?.name;
    return typeof name === 'string' ? printable(name).length : 1;
  }));
  for (const d of defs) {
    let line: string;
    try {
      line = heldEntryLine(d, width, mine, model);
    } catch {
      line = `  ${'?'.padEnd(width)}  malformed entry: not shown`;
    }
    lines.push(line);
  }
  return lines;
}

/** The model keys, and which one the framework uses. */
function renderModelKeys(keys: CredentialDefinition[], model: ModelKeyState | undefined): string[] {
  const lines = ['', "model keys (the agent's settings choose which one is used)"];
  const inUse = model && model !== 'old' ? model : undefined;
  const width = Math.max(0, ...keys.map((d) => d.name.length));
  for (const d of keys) {
    const state = !inUse ? '' : keyInUse(d, model) ? 'in use' : 'kept, not in use';
    lines.push(`  ${d.name.padEnd(width)}  ${state}`.trimEnd());
  }
  if (model === null) lines.push('  in use: unknown — the agent is not running');
  else if (model === 'old') lines.push("  in use: unknown — the agent's image predates model keys in cred (a reset moves it to the current image)");
  // LEGACY(model-key): the key that came with the create/reset request.
  else if (inUse?.source === 'deploy') lines.push(`  in use: the ${inUse.provider} key given at create/reset (${agentCmd('cred', 'set model')} replaces it)`);
  else if (inUse?.source === 'none') lines.push(`  in use: none — add one: ${agentCmd('cred', `set model provider=${inUse.provider || '0g-compute'}`)}`);
  if (inUse?.issue) lines.push(`  ${printable(inUse.issue)}`);
  return lines;
}

/** What the running agent says about its model key (see {@link ModelKeyState}). */
async function modelKeyState(cred: AgenticID['credentials'], sealId: Hash, at?: { agentUrl: string }): Promise<{ state: ModelKeyState; logins: LoginStates }> {
  const loaded = await cred.loaded(sealId, at).catch(() => undefined);
  if (!loaded) return { state: null, logins: null };
  const logins: Record<string, { loggedInAt?: number; awaiting?: boolean; savedBy?: string; loginEnded?: string; renewedAt?: number }> = {};
  for (const e of Array.isArray(loaded.entries) ? loaded.entries : []) {
    if (e.status === 'awaiting_login') logins[e.name] = { awaiting: true, ...(e.login_ended ? { loginEnded: e.login_ended } : {}) };
    else if (e.logged_in_at) logins[e.name] = { loggedInAt: e.logged_in_at, ...(e.saved_by ? { savedBy: e.saved_by } : {}), ...(e.renewed_at ? { renewedAt: e.renewed_at } : {}) };
  }
  return { state: loaded.model ?? 'old', logins };
}

/**
 * The provider a `model` subcommand means: `provider=`, or `model.<id>`;
 * else the one the agent's settings use; with none there, the one provider
 * the set holds a key for, or 0g-compute when it holds none.
 */
async function modelProviderOf(ag: AgenticID, sealId: Hash, name: string, args: string[], defs: CredentialDefinition[]): Promise<string> {
  let provider = name.startsWith(MODEL_KEY_PREFIX) ? name.slice(MODEL_KEY_PREFIX.length) : undefined;
  for (const a of args) {
    const m = /^provider=(.*)$/.exec(a);
    if (!m) throw usage(`unknown argument "${a}"`, MODEL_USAGE);
    if (provider !== undefined && provider !== m[1]) throw usage(`${name} and provider=${m[1]} name two providers`, MODEL_USAGE);
    provider = m[1];
  }
  if (provider === undefined) {
    const { settings } = await ag.agent.getSettings(sealId);
    if (settings?.provider) return settings.provider;
    const stored = defs.filter((d) => d.inference).map((d) => d.inference!.provider);
    if (stored.length > 1) throw usage(`the agent's settings name no provider and keys for ${stored.join(', ')} are kept: give provider=`, MODEL_USAGE);
    provider = stored[0] ?? '0g-compute';
  }
  if (!/^[a-z0-9][a-z0-9-]*$/.test(provider) || !NAME_RE.test(modelKeyName(provider))) throw usage(`not a provider id: "${provider}"`, MODEL_USAGE);
  return provider;
}

const MODEL_WAIT_MS = 120_000;
const MODEL_POLL_MS = 2_000;

function pause(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
  });
}

/** What became of a model key pushed to the running agent, once it says. */
async function modelApplied(cred: AgenticID['credentials'], sealId: Hash, provider: string, valueHash: string, io: CredIO, at?: { agentUrl: string }): Promise<string> {
  const until = Date.now() + MODEL_WAIT_MS;
  for (;;) {
    // The agent applies the key after it took the set.
    await pause(MODEL_POLL_MS, io.signal);
    const m = (await cred.loaded(sealId, at).catch(() => undefined))?.model;
    if (m?.source === 'credentials' && m.provider === provider && m.value_hash?.toLowerCase() === valueHash.toLowerCase()) return 'in use now';
    if (m?.issue) return `kept, but not in use: ${printable(m.issue)}`;
    if (m?.provider && m.provider !== provider) return `kept — the agent's settings use ${m.provider}; this key is used once they switch (${agentCmd('settings', `provider=${provider}`)})`;
    if (Date.now() >= until || io.signal?.aborted) return `kept; not confirmed in use yet — ${agentCmd('cred')} shows which key is in use`;
  }
}

/**
 * Where this machine notes the model key it stored for an agent and
 * provider: the stored value is sealed to the agent (a fresh encryption each
 * time), so only this note tells the same key apart. A hash salted with the
 * agent and provider, never the key (config.ts, model-key-marks.json).
 */
function modelKeyMarkOf(sealId: Hash, provider: string, value: string): { markKey: string; keyMark: string } {
  const seal = sealId.toLowerCase();
  return { markKey: `${seal}:${provider}`, keyMark: keccak256(toBytes(`agentdna-model-key-mark\n${seal}\n${provider}\n${value}`)) };
}

/** `cred <agent> set model …`: the value is asked for, as any other. */
async function modelSetOp(ag: AgenticID, sealId: Hash, provider: string, defs: CredentialDefinition[], io: CredIO, at?: { agentUrl: string }): Promise<void> {
  const cred = ag.credentials;
  const name = modelKeyName(provider);
  const { state } = await modelKeyState(cred, sealId, at);
  if (state === 'old') {
    throw new CliError('INFERENCE_PROVIDER_UNSUPPORTED', "this agent's image does not take model keys from cred", {
      remedy: `reset the agent (it starts on the current image), then repeat; until then a reset with the ${provider} key changes it`,
    });
  }
  const value = (await pickModelKey(provider, keyPromptOf(io)))!;
  // The same key this machine stored last, still the one in the set: nothing to write.
  const { markKey, keyMark } = modelKeyMarkOf(sealId, provider, value);
  const had = loadModelKeyMarks()[markKey];
  const stored = defs.find((d) => d.name === name);
  if (had && stored && had.keyMark === keyMark && had.valueHash.toLowerCase() === stored.value_hash.toLowerCase()) {
    if (io.json) return emitOk({ sealId, name, provider, unchanged: true, valueHash: stored.value_hash });
    io.out(`unchanged ${name}: the agent's credential set already holds this key`);
    return;
  }
  // From here on nothing is asked: the set, then the wait for the agent.
  return quietOf(io)(async () => {
    const out = await cred.setModelKey(sealId, provider, value, at).catch(conflict);
    recordModelKeyMark(markKey, { valueHash: out.valueHash, keyMark });
    if (io.json) return emitOk({ sealId, version: out.version, name, provider, valueHash: out.valueHash, pushWarning: out.pushWarning ?? null, ...(out.notice ? { notice: out.notice } : {}) });
    io.out(`${stored ? 'changed' : 'added'} ${name}`);
    if (out.notice) io.out(out.notice);
    if (out.pushWarning) return io.out(`stored, but not applied to the running agent: ${out.pushWarning} — it applies on the next boot`);
    // LEGACY(model-key): the parenthesis goes with the images that read only the request.
    if (state === null) return io.out('the agent is not running: it takes the key when it starts on a current image (an image from before model keys in cred skips it and keeps the key given at create/reset)');
    io.out(`waiting for the running agent to take it (up to ${MODEL_WAIT_MS / 60_000} minutes)…`);
    io.out(await modelApplied(cred, sealId, provider, out.valueHash, io, at));
  });
}

/** `cred <agent> rm model …`. */
async function modelRmOp(ag: AgenticID, sealId: Hash, provider: string, defs: CredentialDefinition[], io: CredIO, at?: { agentUrl: string }): Promise<void> {
  const cred = ag.credentials;
  const name = modelKeyName(provider);
  if (!defs.some((d) => d.name === name)) throw new CliError('BAD_FLAG', `no model key for ${provider}`, { remedy: 'cred <agent>' });
  const { state } = await modelKeyState(cred, sealId, at);
  const inUse = !!state && state !== 'old' && state.source === 'credentials' && state.provider === provider;
  const prompt = keyPromptOf(io);
  if (inUse && prompt.interactive && !await prompt.confirm(`${name} is the key the agent uses: without another ${provider} key it cannot call its model. Remove it?`, false)) {
    return io.out('kept');
  }
  const out = await cred.removeModelKey(sealId, provider, at).catch(conflict);
  if (io.json) return emitOk({ sealId, version: out.version, removed: name, pushWarning: out.pushWarning ?? null });
  io.out(`removed ${name}. Revoke it at the provider too: removing it here does not.`);
  if (inUse) {
    // LEGACY(model-key): "goes back to the key given at create/reset" holds only while keys come with the request.
    io.out(`it was in use: the agent goes back to the ${provider} key given at create/reset, if it has one; without one it cannot call its model until there is a key (${agentCmd('cred', `set model provider=${provider}`)})`);
  }
  if (out.pushWarning) io.out(`the running agent did not take it: ${out.pushWarning} — it keeps the key until its next boot`);
}

/**
 * A provider switch in the settings: the set must hold a key for the new
 * provider, or the agent would refuse the switch. Asks for one (Enter takes
 * the key login saved) and stores it, unless the set holds one already.
 * `unsupported`: the running agent's image, or the attestor, predates model
 * keys in the set (a reset with the key does it there).
 */
export async function ensureModelKey(ag: AgenticID, sealId: Hash, provider: string, io: Pick<CredIO, 'json' | 'out' | 'secret' | 'keyPrompt'>, at?: { agentUrl: string }): Promise<'kept' | 'added' | 'unsupported'> {
  const cred = ag.credentials;
  const { state } = await modelKeyState(cred, sealId, at);
  if (state === 'old') return 'unsupported';
  // LEGACY(model-key): the key given with the create/reset request is for
  // that provider: nothing to add.
  if (state?.deploy_provider === provider) return 'kept';
  // An attestor that keeps no credential sets: the reset path too.
  const cur = await cred.get(sealId).catch((e: unknown) => {
    if (/HTTP 404/.test(e instanceof Error ? e.message : String(e))) return undefined;
    throw e;
  });
  if (!cur) return 'unsupported';
  const name = modelKeyName(provider);
  if (cur.definitions.some((d) => d.name === name)) return 'kept';
  if ((cur.others ?? []).some((o) => o.verified && o.definitions.some((d) => d.name === name))) return 'kept';
  io.out(`the agent has no ${provider} model key yet`);
  const value = (await pickModelKey(provider, keyPromptOf(io)))!;
  const out = await cred.setModelKey(sealId, provider, value, at).catch(conflict);
  const { markKey, keyMark } = modelKeyMarkOf(sealId, provider, value);
  recordModelKeyMark(markKey, { valueHash: out.valueHash, keyMark });
  io.out(`added ${name}${out.pushWarning ? `; not applied to the running agent: ${out.pushWarning}` : ''}`);
  if (state === null) io.out('saved; the agent takes this model key when it next starts');
  return 'added';
}

/** The name sealed gives a value a token request keeps (sealed/internal/credentials/token.go). */
function derivedName(entry: string, t: TokenRequestTemplate['take'][number]): string {
  const n = t.name || `${entry}.${t.field}`;
  return n.startsWith('derived:') ? n : `derived:${n}`;
}

/** Pending requests, the agent's own words kept apart from what sealed knows. */
export function renderPending(list: PendingCredentialRequest[]): string[] {
  const open = list.filter((p) => p.status === 'pending');
  if (!open.length) return ['nothing waiting'];
  const lines: string[] = [];
  for (const p of open) {
    lines.push(`${printable(p.auth_req_id.slice(0, 10))}  ${printable(p.op)} ${printable(p.name)}   (the request lapses ${dateText(p.expires_at)})`);
    lines.push(...factLines(p));
    if (typeof p.holder === 'string' && p.holder) lines.push(`  held by ${printable(p.holder)}: only its holder answers a reveal or login of it`);
    if (p.reason) lines.push(`  the agent says: ${printable(JSON.stringify(p.reason))}`);
    lines.push(`  answer: ${answerHint(p)}`);
  }
  return lines;
}

/**
 * Text that came from the agent (or through it), made safe to print: control
 * characters are shown escaped, so nothing it wrote can move the cursor or
 * rewrite what the owner reads.
 */
export function printable(v: unknown): string {
  // Control characters, format characters (bidi overrides and the like),
  // spaces other than the plain one, and letters that draw as blanks, which
  // could make a line read differently from what it holds.
  // eslint-disable-next-line no-control-regex
  return String(v).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u115f\u1160\u3164\uffa0\u2800]|\p{Cf}|[^\P{Zs} ]/gu, (c) => `\\u${c.codePointAt(0)!.toString(16).padStart(4, '0')}`);
}

/** What sealed knows about a request, without the empty fields. */
function factLines(p: PendingCredentialRequest): string[] {
  const f = (p.facts ?? {}) as Record<string, unknown>;
  const out: string[] = [];
  if (typeof f.source === 'string' && f.source) out.push(`  entry      set by ${printable(f.source)}${typeof f.from === 'string' && f.from ? `, from ${printable(f.from)}` : ''}`);
  if (Array.isArray(f.hosts) && f.hosts.length) out.push(`  hosts      ${f.hosts.map(printable).join(', ')}`);
  if (typeof f.expires_at === 'number' && f.expires_at > 0) out.push(`  entry expires ${dateText(f.expires_at)}`);
  if (typeof f.why === 'string' && f.why) out.push(`  why        ${printable(f.why)}`);
  if (f.params && typeof f.params === 'object') {
    for (const [k, v] of Object.entries(f.params as Record<string, unknown>)) out.push(`  ${printable(k).padEnd(10)} ${printable(v)}   (asked by the agent)`);
  }
  // The agent's own parameters, labelled as such: never laid out like what
  // sealed knows.
  for (const [k, v] of Object.entries(p.params ?? {})) out.push(`  the agent's ${printable(k)}: ${printable(v)}`);
  return out;
}

function answerHint(p: PendingCredentialRequest): string {
  if (p.op === 'login') return `${agentCmd('cred', `connect ${p.name} ${printable(p.params?.url ?? '<mcp-url>')}`)}   (or deny)`;
  // A web login the agent asks for is added by approving it (the agent then saves its own login into it).
  if (p.op === 'add' && p.params?.site) return `${agentCmd('cred', `approve ${printable(p.auth_req_id.slice(0, 10))}`)}   (or deny)`;
  if (p.op === 'add') return `${agentCmd('cred', `set ${p.name}${p.params?.preset ? ` preset=${printable(p.params.preset)}` : ' …'}`)}   (or deny)`;
  return agentCmd('cred', 'approve | deny');
}

type AuditRecord = Awaited<ReturnType<AgenticID['credentials']['audit']>>[number];

export function renderAudit(recs: AuditRecord[]): string[] {
  if (!recs.length) return ['no credential use recorded'];
  const where = (r: AuditRecord): string => (r.method && r.host ? `${r.method} ${r.host}` : r.host ?? '');
  const counted = recs.filter((r) => r.count);
  const listed = recs.filter((r) => !r.count);
  const lines = counted.map((r) =>
    printable(`${r.op}  ${(r.names ?? []).join(',')}  ${where(r)}  ${r.result} ×${r.count}  (${r.first ?? '?'} … ${r.ts})`),
  );
  if (counted.length && listed.length) lines.push('');
  for (const r of listed) lines.push(printable([r.ts, r.op, (r.names ?? []).join(','), where(r), r.result].filter(Boolean).join('  ')));
  return lines;
}

/** Entry names last read per agent (by sealId), for completion in the shell. */
const credNames = new Map<string, string[]>();

/** The entry names last read for an agent in this process; none before a read. */
export function cachedCredNames(sealId: string): string[] {
  return credNames.get(sealId.toLowerCase()) ?? [];
}

/** How the operation talks to whoever runs it. */
export interface CredIO {
  /** `--json`: emit one envelope instead of lines. */
  json: boolean;
  /** Wait for a connection to complete before returning, and say so. */
  wait?: boolean;
  /** Stops that wait, not the login (the session's Ctrl-C or Esc). */
  signal?: AbortSignal;
  out(line: string): void;
  /** Read a value without echoing it. */
  secret(prompt: string): Promise<string>;
  /** Write the CLI's own control sequence (a terminal reset), unfiltered; absent off a terminal. */
  raw?(s: string): void;
  /** How a model key is asked for (cli/modelkey.ts); by default, as a script is: nothing asked. */
  keyPrompt?: KeyPrompt;
  /** Runs a stretch that asks nothing, a wait (the shell sets its keyboard aside meanwhile). */
  quiet?<T>(f: () => Promise<T>): Promise<T>;
  /**
   * The owner's own browser for a web login's `connect`: by default one found
   * on this computer, when a person is at the terminal; null: none (the
   * agent's standby page).
   */
  local?: LocalLogin | null;
}

/**
 * The local login a connect uses, or why there is none: none for `--json` or
 * an operation that does not wait (nothing said), off a terminal, or with no
 * browser here.
 */
function localLoginOf(io: CredIO): { local?: LocalLogin; why?: string } {
  if (io.json || !io.wait) return {};
  if (io.local !== undefined) return io.local ? { local: io.local } : { why: 'no browser on this computer' };
  if (!process.stdin.isTTY || !process.stdout.isTTY) return { why: 'not run in a terminal, so nobody here to log in' };
  const local = defaultLocalLogin();
  return local ? { local } : { why: findBrowser() ? 'it needs Node 22 or newer' : 'no Chrome, Chromium, Edge or Brave found on this computer (AGENTIC_BROWSER names one)' };
}

/** io.quiet, or the stretch as it is. */
const quietOf = (io: CredIO) => io.quiet ?? (<T>(f: () => Promise<T>): Promise<T> => f());

/** The model key prompt of an operation: its own, or a script's. */
function keyPromptOf(io: Pick<CredIO, 'json' | 'out' | 'secret' | 'keyPrompt'>): KeyPrompt {
  return io.keyPrompt ?? { interactive: false, out: io.out, secret: io.secret, confirm: async (_q, def) => def };
}

/** A yes/no question on the terminal; Enter answers `def`. */
export async function readConfirm(question: string, def: boolean): Promise<boolean> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const a = (await new Promise<string>((resolve, reject) => {
      // Ctrl-C (or Ctrl-D, which closes it) cancels the question and the
      // command, as at readSecret; the close after an answer changes nothing.
      rl.on('SIGINT', () => reject(cancelled()));
      rl.on('close', () => reject(cancelled()));
      rl.question(`${question} [${def ? 'Y/n' : 'y/N'}] `, resolve);
    })).trim().toLowerCase();
    return a ? a.startsWith('y') : def;
  } finally {
    rl.close();
  }
}

/**
 * The model key prompt of a one-shot command: a person at a terminal is
 * asked; a script (stdin piped, `--json`) is not. `readPipe`: a script may
 * pipe the key in (`cred set`, whose value is read from stdin); otherwise its
 * stdin is left alone and the key on this machine is used.
 */
export function commandKeyPrompt(json: boolean, out: (line: string) => void, opts: { readPipe: boolean }): KeyPrompt {
  const interactive = !!process.stdin.isTTY && !json;
  return {
    interactive,
    out,
    secret: (prompt) => (interactive ? readSecret(prompt) : opts.readPipe && !process.stdin.isTTY ? readSecret(prompt) : Promise.resolve('')),
    confirm: readConfirm,
  };
}

function conflict(e: unknown): never {
  if (e instanceof CredentialsConflictError) {
    throw new CliError('CREDENTIALS_CONFLICT', e.message, {
      remedy: 're-run the same command to apply your change on top of the current version',
      details: { currentVersion: e.currentVersion, ownerEpoch: e.ownerEpoch },
    });
  }
  throw e;
}

/** `disconnect` (and `rm` of a connection): revoke at the server when it can be, then remove. */
async function disconnectOp(cred: AgenticID['credentials'], sealId: Hash, name: string, io: CredIO, at?: { agentUrl: string }): Promise<void> {
  const web = !!(await cred.get(sealId)).definitions.find((d) => d.name === name)?.browser;
  const out = await cred.disconnect(sealId, name, at).catch(conflict);
  if (io.json) return emitOk({ sealId, version: out.version, disconnected: name, revoked: out.revoked, changed: !!out.changed, note: out.note ?? null, pushWarning: out.pushWarning ?? null });
  if (web) {
    io.out(`disconnected ${name}; ${out.forgotten ? (out.note ?? 'the agent\'s browser forgets the login') : `the running agent did not take it (${out.note ?? 'unknown'}); removing the entry ends it at the next boot`}`);
    return;
  }
  io.out(`disconnected ${name}; ${out.changed ? out.note : out.revoked ? 'its tokens are revoked at the server' : `not revoked at the server: ${out.note ?? 'unknown'}`}`);
  if (out.pushWarning) {
    io.out(`the running agent did not take it: ${out.pushWarning}`);
    if (!out.forgotten) io.out(`the agent still holds the login until its next boot: revoke the app's access at the service, and restart the agent`);
  }
}

/** Match an id prefix against the pending list; with no id, the only request waiting. */
function pickPending(list: PendingCredentialRequest[], raw: string | undefined): PendingCredentialRequest {
  const open = list.filter((p) => p.status === 'pending');
  if (!raw) {
    if (open.length === 1) return open[0];
    throw new CliError('BAD_FLAG', open.length ? `${open.length} requests are waiting — give one's id: ${open.map((p) => `${p.auth_req_id.slice(0, 10)} (${p.op} ${p.name})`).join(', ')}` : 'nothing is waiting', {
      remedy: 'cred <agent> pending',
    });
  }
  const want = raw.toLowerCase();
  if (!/^0x[0-9a-f]{4,64}$/.test(want)) throw new CliError('BAD_FLAG', `not a request id: "${raw}"`, { remedy: 'cred <agent> approve|deny [<id>]   (ids: cred <agent> pending)' });
  const hits = list.filter((p) => p.status === 'pending' && p.auth_req_id.toLowerCase().startsWith(want));
  if (hits.length !== 1) {
    throw new CliError('BAD_FLAG', hits.length ? `${raw} matches ${hits.length} requests — add more hex` : `no pending request ${raw}`, {
      remedy: 'cred <agent> pending',
    });
  }
  return hits[0];
}

/** `set <name> site=…`: define (or change) a web login; it takes no value. */
async function webSetOp(cred: AgenticID['credentials'], sealId: Hash, rest: string[], io: CredIO, at?: { agentUrl: string }): Promise<void> {
  const name = checkCredName(rest[0], WEB_SET_USAGE);
  const cur = await cred.get(sealId);
  const stored = cur.definitions.find((d) => d.name === name);
  if (stored && !stored.browser) throw new CliError('BAD_FLAG', `${name} is already a credential that is not a web login`, { remedy: `pick another name, or ${agentCmd('cred', `rm ${name}`)}` });
  const entry = { ...parseWebArgs(rest.slice(1), WEB_SET_USAGE, stored ? inputOf(stored) : undefined), name };
  const others = cur.definitions.filter((d) => d.name !== name).map(inputOf);
  const out = await cred.put(sealId, [...others, entry], { baseVersion: cur.version, ...at }).catch(conflict);
  if (io.json) return emitOk({ sealId, version: out.version, name, sites: entry.browser.sites, applied: out.applied, pushWarning: out.pushWarning ?? null });
  const kept = stored && JSON.stringify([...stored.browser!.sites].sort()) === JSON.stringify([...entry.browser.sites].sort());
  io.out(`${stored ? 'changed' : 'added'} the web login ${name} for ${entry.browser.sites.join(', ')}${stored && !kept ? ' (other sites: its saved login no longer stands)' : ''}`);
  io.out(`  the agent saves its own login into it (browser_session_save ${name}); to log it in with your own account: ${agentCmd('cred', `connect ${name}`)}`);
  if (out.pushWarning) io.out(`stored, but not applied to the running agent: ${out.pushWarning} — it applies on the next boot`);
  else io.out(out.applied ? 'applied to the running agent' : 'saved for the next start');
}

/**
 * `connect <name> site=…` (or a web login's name alone): define the web
 * login if needed, then hand the agent's browser to the owner on its
 * standby page, and wait for the login to be saved.
 */
async function webConnectOp(
  cred: AgenticID['credentials'], sealId: Hash, name: string, args: string[],
  cur: Awaited<ReturnType<AgenticID['credentials']['get']>>, io: CredIO, agentUrl?: string,
): Promise<void> {
  const stored = cur.definitions.find((d) => d.name === name);
  if (stored && !stored.browser) throw new CliError('BAD_FLAG', `${name} is already a credential that is not a web login`, { remedy: `pick another name, or ${agentCmd('cred', `rm ${name}`)}` });
  const remoteArg = args.find((a) => a.startsWith('remote='));
  if (remoteArg && !/^remote=(yes|no)$/.test(remoteArg)) throw usage('remote= takes yes or no', WEB_CONNECT_USAGE);
  const remote = remoteArg === 'remote=yes';
  const want = { ...parseWebArgs(args.filter((a) => !a.startsWith('remote=')), WEB_CONNECT_USAGE, stored ? inputOf(stored) : undefined), name };
  const base = agentUrl ?? (await cred.agentUrl(sealId));
  const same = !!stored && JSON.stringify(definitionOf(inputOf(stored), '' as Hash)) === JSON.stringify(definitionOf(want, '' as Hash));
  if (!same) {
    const others = cur.definitions.filter((d) => d.name !== name).map(inputOf);
    const out = await cred.put(sealId, [...others, want], { baseVersion: cur.version, agentUrl: base }).catch(conflict);
    if (out.pushWarning) {
      throw new CliError('UNKNOWN', `the web login is stored, but the running agent did not take it: ${out.pushWarning}`, {
        remedy: 'start the agent, then run the same connect command again',
      });
    }
  }
  const before = (await cred.loaded(sealId, { agentUrl: base }).catch(() => undefined))?.entries.find((e) => e.name === name);
  const { standbyUrl } = await cred.loginInBrowser(sealId, name, { agentUrl: base }).catch((e: unknown) => {
    const msg = e instanceof Error ? e.message : String(e);
    if (/HTTP 503\b/.test(msg)) {
      const kept = same ? '' : ` (${name} is stored; the agent can still save its own login into it)`;
      const why = /cannot hand itself over now \(([^)]*)\)/.exec(msg)?.[1];
      if (why) {
        throw new CliError('UNKNOWN', `the agent's browser cannot hand itself over now (${why === 'busy' ? 'it is with you already: a human check or another hand-off' : printable(why)})${kept}`, {
          remedy: 'finish what is on the standby page, then run the same connect command again',
        });
      }
      throw new CliError('UNKNOWN', `the agent's browser did not answer${kept}`, {
        remedy: 'turn the browser on in the agent\'s settings (others.mcpServers, the "browser" server), then run the same connect command again',
      });
    }
    // An image from before web logins: the entry is not one it knows.
    if (/HTTP 404\b/.test(msg)) {
      throw new CliError('RUNTIME_TOO_OLD', `this agent's runtime has no web logins yet — it comes with a newer image (${name} stays defined)`, {
        remedy: lifecycleTo('reset', 'move it to the current image, then connect again'),
      });
    }
    throw e;
  });
  const sites = want.browser.sites.join(', ');
  if (io.json) return emitOk({ sealId, name, sites: want.browser.sites, standbyUrl });
  const { local, why } = remote ? {} : localLoginOf(io);
  // The login goes only to this agent's own page (sealed takes no other link either).
  if (local && new URL(standbyUrl).origin === new URL(base).origin) {
    const done = await webLocalLogin(local, { cred, sealId, base, name, sites: want.browser.sites, standbyUrl, before, io });
    if (done) return;
  } else if (why) io.out(`Not logging in in a browser on this computer (${why}): in the agent's own browser instead.`);
  io.out(`Open this link: the agent's browser is handed to you. Log in to ${sites} there, then press Done (20 minutes):`);
  io.out('');
  io.out(`  ${printable(standbyUrl)}`);
  io.out('');
  io.out('Only the login (cookies, and the site\'s storage) is kept, never your password. The agent then uses this login as its own.');
  if (!io.wait) {
    io.out(`When you have pressed Done, \`${agentCmd('cred')}\` lists ${name} as logged in.`);
    return;
  }
  io.out(`waiting for the login (${io.signal ? 'Ctrl-C or Esc' : 'Ctrl-C'} stops waiting, not the hand-off)…`);
  return quietOf(io)(async () => {
    for (const deadline = Date.now() + 20 * 60_000; Date.now() < deadline; ) {
      await new Promise<void>((r) => {
        if (io.signal?.aborted) return r();
        const t = setTimeout(r, 3000);
        io.signal?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true });
      });
      if (io.signal?.aborted) {
        io.out(`stopped waiting; the hand-off goes on, and ${agentCmd('cred')} shows ${name} logged in once you press Done`);
        return;
      }
      const now = (await cred.loaded(sealId, { agentUrl: base }).catch(() => undefined))?.entries.find((e) => e.name === name);
      // The owner's login (an agent's own save meanwhile is not it; a renewal keeps the login time).
      if (now?.logged_in_at && now.logged_in_at !== before?.logged_in_at && now.saved_by === 'owner') {
        io.out(`logged in: the agent's browser keeps its login to ${sites}`);
        return;
      }
      if (now?.login_ended && now.login_ended !== before?.login_ended) {
        io.out(`the hand-off ended without a login (${printable(now.login_ended)}); start again with the same command`);
        return;
      }
    }
    io.out('not completed within 20 minutes; start again with the same command');
  });
}

/**
 * A web login's `connect` in the owner's own browser: open it at the site
 * with a new empty profile, wait for the owner's Enter, read the login of the
 * sites, keep what a login is (as the agent's browser keeps its own saves),
 * seal it to the agent and send it to sealed on the owner-signed route
 * (sealed saves it as the owner's; the agent's browser installs it and its
 * login hand-off, on meanwhile so the owner may log in there instead, ends),
 * close the window. -> false when this cannot be done here (no browser, or
 * an agent from before logins sent this way): the caller offers the standby
 * page.
 */
async function webLocalLogin(local: LocalLogin, a: {
  cred: AgenticID['credentials']; sealId: Hash; base: string; name: string; sites: string[]; standbyUrl: string;
  before?: { logged_in_at?: number }; io: CredIO;
}): Promise<boolean> {
  const { io, sites } = a;
  const list = sites.join(', ');
  let w;
  try { w = await local.open(`https://${sites[0]}/`); } catch (e) {
    io.out(`could not open a browser on this computer (${printable(e instanceof Error ? e.message : String(e))}); log in in the agent's own browser instead.`);
    return false;
  }
  // Until the login is saved, handed back, or left to the agent's page, a way
  // out of here (Ctrl-C, an error) gives the agent its browser back too.
  let settled = false;
  try {
    io.out(`A ${printable(w.label)} window opened on this computer with a new empty profile (not your usual browser): log in to ${list} there, then come back here and press Enter.`);
    io.out('On Enter the window closes, opens again for a moment to read the login, and closes.');
    io.out(`Only the login of ${list} (its cookies and storage) goes to the agent, never your password; other sites' logins (Google's, if you log in with Google) stay in that window and are deleted with it.`);
    io.out(`If logging in there does not work, log in in the agent's own browser instead and press Done there (20 minutes): ${printable(a.standbyUrl)}`);
    for (;;) {
      const answer = (await io.secret('press Enter when you are logged in (q, Enter: cancel): ')).trim().toLowerCase();
      if (answer === 'q') {
        settled = true;
        await endLogin(a.standbyUrl, a.name);
        io.out('cancelled: nothing was sent, and the agent has its browser back');
        return true;
      }
      // Logged in on the agent's own page meanwhile (Done there)? A new login of the owner's,
      // not the agent's save nor a renewal (which keeps the login time).
      const now = (await a.cred.loaded(a.sealId, { agentUrl: a.base }).catch(() => undefined))?.entries.find((e) => e.name === a.name);
      if (now?.logged_in_at && now.logged_in_at !== a.before?.logged_in_at && now.saved_by === 'owner') {
        settled = true;
        io.out(`logged in: the agent's browser keeps its login to ${list}`);
        return true;
      }
      let captured;
      try { captured = await w.capture(sites); } catch (e) {
        // The agent's own browser stays handed over for the owner: that way, then.
        settled = true;
        io.out(`could not read the login from that window (${printable(e instanceof Error ? e.message : String(e))}); log in in the agent's own browser instead.`);
        return false;
      }
      const { state: raw, forced } = captured;
      if (forced) io.out('(the browser did not close by itself within 30 s and was ended: a login of the last moments may be missing)');
      const f = filterLoginState(raw, sites);
      const keys = f.state.origins.reduce((n, o) => n + o.localStorage.length, 0);
      if (!f.state.cookies.length && !keys) {
        io.out(`nothing of ${list} in that window yet: it opens again, log in there first`);
        await w.reopen();
        continue;
      }
      try {
        await a.cred.saveBrowserLogin(a.sealId, a.name, f.state, { agentUrl: a.base });
      } catch (e) {
        const { status, code, message } = e as { status?: number; code?: string; message?: string };
        if (status === 400) { io.out(`not taken: ${printable(message ?? '')}; the window opens again`); await w.reopen(); continue; }
        // An agent from before logins sent this way has no such route: its own browser then.
        if ((status === 404 || status === 405) && !code) {
          settled = true;
          io.out('this agent takes no login from your computer yet (an older image): log in in its own browser instead.');
          return false;
        }
        throw new CliError('UNKNOWN', `the agent did not take the login: ${printable(message ?? String(e))}`, { remedy: 'start again with the same command' });
      }
      settled = true;
      const dropped = f.dropped.length ? `; left out ${f.dropped.length} storage items that do not look like a login or are too big` : '';
      io.out(`logged in: the agent's browser keeps its login to ${list} (${f.state.cookies.length} cookies, ${keys} storage items${dropped}; sent sealed to the agent)`);
      return true;
    }
  } finally {
    const left = await w.close().catch(() => undefined);
    if (left) io.out(`the window's profile could not be deleted: delete ${printable(left)} yourself (it holds the logins made in it)`);
    if (!settled) await endLogin(a.standbyUrl, a.name);
  }
}

/**
 * Run one `cred <agent> …` subcommand. `agentUrl` is the running container's
 * base when the caller already knows it; otherwise the SDK reads it from the
 * deployment row.
 */
export async function credOp(ag: AgenticID, sealId: Hash, args: string[], io: CredIO, agentUrl?: string): Promise<void> {
  const [sub = 'ls', ...rest] = args;
  // Every read of the set leaves its names for completion.
  const cred = Object.create(ag.credentials) as AgenticID['credentials'];
  cred.get = async (seal: Hash) => {
    const cur = await ag.credentials.get(seal);
    credNames.set(seal.toLowerCase(), cur.definitions.map((d) => d.name));
    return cur;
  };
  // …and every write it makes keeps them current.
  const named = (seal: Hash, change: (names: string[]) => string[]) => credNames.set(seal.toLowerCase(), change(cachedCredNames(seal)));
  cred.put = async (seal, entries, opts) => {
    const out = await ag.credentials.put(seal, entries, opts);
    named(seal, () => entries.map((e) => e.name));
    return out;
  };
  cred.remove = async (seal, name, opts) => {
    const out = await ag.credentials.remove(seal, name, opts);
    named(seal, (names) => names.filter((n) => n !== name));
    return out;
  };
  cred.setModelKey = async (seal, provider, value, opts) => {
    const out = await ag.credentials.setModelKey(seal, provider, value, opts);
    named(seal, (names) => [...new Set([...names, modelKeyName(provider)])]);
    return out;
  };
  const at = agentUrl ? { agentUrl } : undefined;
  switch (sub) {
    case 'presets':
      if (io.json) return emitOk({ presets: CRED_PRESETS });
      for (const l of renderPresets()) io.out(l);
      return;
    case 'ls':
    case 'list': {
      const cur = await cred.get(sealId);
      // Whether a login entry's login is done, and which model key is in
      // use, is the running agent's to say.
      const { state, logins } = await modelKeyState(cred, sealId, at);
      const shownLogins = cur.definitions.some((d) => d.mcp || d.browser) ? logins : undefined;
      if (io.json) {
        return emitOk({ sealId, version: cur.version, ownerEpoch: cur.ownerEpoch, credentials: cur.definitions,
          ...(cur.others?.length ? { others: cur.others } : {}),
          ...(shownLogins !== undefined ? { logins: shownLogins } : {}), modelInUse: state === 'old' ? null : state });
      }
      for (const l of renderCredentials(cur.definitions, cur.version, shownLogins, state, (cur.others ?? []))) io.out(l);
      return;
    }
    case 'set': {
      if (rest[0] === 'model' || rest[0]?.startsWith(MODEL_KEY_PREFIX)) {
        const cur = await cred.get(sealId);
        return modelSetOp(ag, sealId, await modelProviderOf(ag, sealId, rest[0], rest.slice(1), cur.definitions), cur.definitions, io, at);
      }
      if (rest.slice(1).some((a) => a.startsWith('site='))) return webSetOp(cred, sealId, rest, io, at);
      // Grammar first, before anything is read or signed.
      const name = checkCredName(rest[0]);
      const patch = parseCredArgs(rest.slice(1));
      const cur = await cred.get(sealId);
      const stored = cur.definitions.find((d) => d.name === name);
      const entry = applyCredPatch(name, patch, stored ? inputOf(stored) : undefined);
      const preset = patch.preset ? CRED_PRESETS[patch.preset] : undefined;
      if (preset && !stored && !io.json) io.out(`create it at ${preset.create} — ${preset.tip}`);
      const typed = await io.secret(stored ? `${name} value (Enter keeps the stored one, Ctrl-C cancels): ` : `${name} value (Ctrl-C cancels): `);
      if (typed) entry.value = typed;
      else if (!stored) throw new CliError('BAD_FLAG', `${name} needs a value (pipe it in, or type it at the prompt)`, { remedy: SET_USAGE });
      else if (rest.length === 1) {
        // Enter kept the value and no option changed: nothing to write.
        if (io.json) return emitOk({ sealId, version: cur.version, name, unchanged: true, pushWarning: null });
        io.out(`${name} unchanged — it keeps its value and options`);
        return;
      }
      const others = cur.definitions.filter((d) => d.name !== name).map(inputOf);
      const out = await cred.put(sealId, [...others, entry], { baseVersion: cur.version, ...at }).catch(conflict);
      if (io.json) return emitOk({ sealId, version: out.version, name, applied: out.applied, pushWarning: out.pushWarning ?? null, ...(out.notice ? { notice: out.notice } : {}) });
      if (out.notice) io.out(out.notice);
      const gives = (entry.tokenRequest?.take ?? []).map((t) => `[[credential:${derivedName(name, t)}]]`);
      io.out(gives.length && entry.use === 'token_only'
        ? `${stored ? 'changed' : 'added'} ${name}; the agent asks for a token request on ${name} and then uses ${gives.join(', ')}`
        : `${stored ? 'changed' : 'added'} ${name}; the agent writes [[credential:${name}]] where the key goes`);
      if (out.pushWarning) io.out(`stored, but not applied to the running agent: ${out.pushWarning} — it applies on the next boot`);
      else io.out(out.applied ? 'applied to the running agent' : 'saved for the next start');
      return;
    }
    case 'rm': {
      const [name] = rest;
      if (!name) throw new CliError('BAD_FLAG', 'missing <name>', { remedy: 'cred <agent> rm <name>' });
      if (name === 'model' || name.startsWith(MODEL_KEY_PREFIX)) {
        const cur = await cred.get(sealId);
        return modelRmOp(ag, sealId, await modelProviderOf(ag, sealId, name, rest.slice(1), cur.definitions), cur.definitions, io, at);
      }
      const cur = await cred.get(sealId);
      const def = cur.definitions.find((d) => d.name === name);
      if (!def) throw new CliError('BAD_FLAG', `no credential named ${name}`, { remedy: 'cred <agent>' });
      // A connection is revoked at its server first, as `disconnect` does;
      // a web login is forgotten by the agent's browser first.
      if (def.mcp || def.browser) return disconnectOp(cred, sealId, name, io, at);
      const out = await cred.remove(sealId, name, at).catch(conflict);
      if (io.json) return emitOk({ sealId, version: out.version, removed: name, pushWarning: out.pushWarning ?? null, ...(out.notice ? { notice: out.notice } : {}) });
      io.out(`removed ${name}. Revoke it at its provider too: removing it here does not.`);
      if (out.notice) io.out(out.notice);
      if (out.pushWarning) io.out(`the running agent did not take it: ${out.pushWarning} — the agent can use ${name} until its next boot`);
      return;
    }
    case 'disconnect': {
      const [name] = rest;
      if (!name) throw new CliError('BAD_FLAG', 'missing <name>', { remedy: 'cred <agent> disconnect <name>' });
      const def = (await cred.get(sealId)).definitions.find((d) => d.name === name);
      if (!def?.mcp && !def?.browser) throw new CliError('BAD_FLAG', def ? `${name} is not a connection; remove it with rm` : `no connection named ${name}`, { remedy: def ? `cred <agent> rm ${name}` : 'cred <agent>' });
      return disconnectOp(cred, sealId, name, io, at);
    }
    case 'reveal': {
      const [name, onOff] = rest;
      if (!name || !onOff) throw new CliError('BAD_FLAG', 'usage: cred <agent> reveal <name> on|off', { remedy: 'cred <agent> reveal <name> on|off' });
      const allow = yesNo('reveal', onOff);
      const out = await cred.setAllowReveal(sealId, name, allow, at).catch((e: unknown) => {
        if (e instanceof Error && /is a signing key/.test(e.message)) {
          throw new CliError('BAD_FLAG', e.message.replace(/^credentials: /, ''), { remedy: 'cred <agent>' });
        }
        return conflict(e);
      });
      if (io.json) return emitOk({ sealId, version: out.version, name, allowReveal: allow, pushWarning: out.pushWarning ?? null, ...(out.notice ? { notice: out.notice } : {}) });
      io.out(`${name}: the agent ${allow ? 'may read the value itself' : 'must ask you to read the value'}`);
      if (out.notice) io.out(out.notice);
      if (out.pushWarning) io.out(`the running agent did not take it: ${out.pushWarning} — it applies on the next boot`);
      return;
    }
    case 'pending': {
      const list = await cred.pending(sealId, at);
      if (io.json) return emitOk({ sealId, pending: list.filter((p) => p.status === 'pending') });
      for (const l of renderPending(list)) io.out(l);
      return;
    }
    case 'approve':
    case 'deny': {
      const base = agentUrl ?? (await cred.agentUrl(sealId));
      const item = pickPending(await cred.pending(sealId, { agentUrl: base }), rest[0]);
      // Approving the agent's request for a web login adds it: the agent then saves its own login into it.
      if (sub === 'approve' && item.op === 'add' && typeof item.params?.site === 'string') {
        // An entry of that name already there is not replaced by an approval.
        const stored = (await cred.get(sealId)).definitions.find((d) => d.name === item.name);
        if (stored) {
          throw new CliError('BAD_FLAG', `the agent asks to add ${item.name} for ${item.params.site}, but ${item.name} already exists${stored.browser ? ` (a web login for ${stored.browser.sites.join(', ')})` : ''}: approving would replace it`, {
            remedy: `to change it yourself: ${agentCmd('cred', `set ${item.name} site=${item.params.site}`)}; otherwise ${agentCmd('cred', `deny ${item.auth_req_id}`)}`,
          });
        }
        return webSetOp(cred, sealId, [item.name, `site=${item.params.site}`], io, { agentUrl: base });
      }
      if (sub === 'approve' && item.op !== 'reveal') {
        // Adding a credential or connecting is done, not approved.
        throw new CliError('BAD_FLAG', `a request to ${item.op} ${item.name} is answered by doing it`, {
          remedy: item.op === 'login' ? `cred <agent> connect ${item.name} ${printable(item.params?.url ?? '<mcp-url>')}` : `cred <agent> set ${item.name} …`,
        });
      }
      if (sub === 'approve') await cred.approveOnce(sealId, item.auth_req_id, { agentUrl: base });
      else await cred.deny(sealId, item.auth_req_id, { agentUrl: base });
      if (io.json) return emitOk({ sealId, authReqId: item.auth_req_id, decision: sub === 'approve' ? 'once' : 'deny' });
      io.out(sub === 'approve'
        ? `approved once: ${item.op} ${item.name}. The agent gets it when it sends the request again.`
        : `denied: ${item.op} ${item.name}`);
      return;
    }
    case 'connect': {
      const name = checkCredName(rest[0], CONNECT_USAGE);
      const cur = await cred.get(sealId);
      const stored = cur.definitions.find((d) => d.name === name);
      if (rest.slice(1).some((a) => a.startsWith('site=')) || (stored?.browser && rest.slice(1).every((a) => a.startsWith('remote=')))) {
        return webConnectOp(cred, sealId, name, rest.slice(1), cur, io, agentUrl);
      }
      // An existing connection is connected again as it is defined: with no
      // url, or its own url and no options, its client and scopes are kept.
      const mcpUrl = rest[1] ?? stored?.mcp?.url;
      const reconnect = !!stored?.mcp && stored.mcp.url === mcpUrl && rest.length <= 2;
      let parsed: URL | undefined;
      try {
        parsed = mcpUrl ? new URL(mcpUrl) : undefined;
      } catch {
        parsed = undefined;
      }
      if (!parsed || parsed.protocol !== 'https:' || parsed.username || parsed.password) {
        throw new CliError('BAD_FLAG', 'connect needs the MCP server\'s https URL', { remedy: 'cred <agent> connect linear https://mcp.linear.app/mcp' });
      }
      const mcp: CredentialMCP = { url: mcpUrl! };
      for (const arg of rest.slice(2)) {
        const [k, v = ''] = arg.split(/=(.*)/s);
        if (k === 'client_id' && v) mcp.client_id = v;
        else if (k === 'client_secret_entry' && v) mcp.client_secret_entry = checkCredName(v, CONNECT_USAGE);
        else if (k === 'scope' && v) mcp.scopes = v.split(',').map((x) => x.trim()).filter(Boolean);
        else throw new CliError('BAD_FLAG', `unknown connect option "${arg}"`, { remedy: 'client_id=… client_secret_entry=<entry> scope=a,b' });
      }
      const host = parsed.host.toLowerCase();
      const want: CredentialInput = {
        name, hosts: [host], positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }],
        description: `MCP server ${mcpUrl}`, mcp,
      };
      if (stored && !stored.mcp) throw new CliError('BAD_FLAG', `${name} is already a credential that is not a connection`, { remedy: 'pick another name, or cred <agent> rm ' + name });
      const base = agentUrl ?? (await cred.agentUrl(sealId));
      const same = reconnect || (stored && JSON.stringify(definitionOf(inputOf(stored), '' as `0x${string}`)) === JSON.stringify(definitionOf({ ...want, description: stored.description }, '' as `0x${string}`)));
      if (!same) {
        const others = cur.definitions.filter((d) => d.name !== name).map(inputOf);
        const out = await cred.put(sealId, [...others, want], { baseVersion: cur.version, agentUrl: base }).catch(conflict);
        if (out.pushWarning) {
          throw new CliError('UNKNOWN', `the connection is stored, but the running agent did not take it: ${out.pushWarning}`, {
            remedy: 'start the agent, then run the same connect command again',
          });
        }
      }
      const before = (await cred.loaded(sealId, { agentUrl: base }).catch(() => undefined))?.entries.find((e) => e.name === name);
      const { authorizeUrl } = await cred.connect(sealId, name, { agentUrl: base }).catch(async (e: unknown) => {
        // An image from before connections has no login route: not a
        // half-made connection left behind — one defined just now is taken
        // out again.
        const msg = e instanceof Error ? e.message : String(e);
        if (!(/HTTP 404\b/.test(msg) && /no route/i.test(msg))) throw e;
        let left = '';
        if (!same && !stored) {
          left = await cred.remove(sealId, name, { agentUrl: base }).then(
            () => ` (${name} was not kept)`,
            () => ` (${name} stays defined, not connected: \`${agentCmd('cred', `rm ${name}`)}\` removes it)`,
          );
        } else if (!same) {
          left = ` (${name} keeps the definition just stored; it connects with the same command after the reset)`;
        }
        throw new CliError('RUNTIME_TOO_OLD', `this agent's runtime cannot connect a login yet — it comes with a newer image${left}`, {
          remedy: lifecycleTo('reset', 'move it to the current image, then connect again'),
        });
      });
      if (io.json) return emitOk({ sealId, name, authorizeUrl });
      io.out(`Open this link and log in to connect ${host} to the agent (valid 10 minutes):`);
      io.out('');
      io.out(`  ${printable(authorizeUrl)}`);
      io.out('');
      if (!io.wait) {
        io.out(`When you have finished in the browser, \`${agentCmd('cred')}\` lists ${name}; the agent uses [[credential:${name}]] as its bearer token for ${host}.`);
        return;
      }
      io.out(`waiting for the connection to complete (${io.signal ? 'Ctrl-C or Esc' : 'Ctrl-C'} stops waiting, not the login)…`);
      return quietOf(io)(async () => {
        for (const deadline = Date.now() + 10 * 60_000; Date.now() < deadline; ) {
          await new Promise<void>((r) => {
            if (io.signal?.aborted) return r();
            const t = setTimeout(r, 3000);
            io.signal?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true });
          });
          if (io.signal?.aborted) {
            io.out(`stopped waiting; the login goes on in the browser, and ${agentCmd('cred')} shows ${name} connected once it is done`);
            return;
          }
          const now = (await cred.loaded(sealId, { agentUrl: base }).catch(() => undefined))?.entries.find((e) => e.name === name);
          if (now?.logged_in_at && now.logged_in_at !== before?.logged_in_at) {
            io.out(`connected: the agent uses [[credential:${name}]] as its bearer token for ${host}`);
            return;
          }
        }
        io.out(`not completed within 10 minutes; start again with the same command`);
      });
    }
    case 'log': {
      const n = Number(rest[0]) || 50;
      const all = await cred.audit(sealId, at).catch((e: unknown) => {
        // An image from before the credential log has no route for it.
        if (/HTTP 404\b/.test(e instanceof Error ? e.message : String(e))) {
          throw new CliError('RUNTIME_TOO_OLD', "this agent's runtime has no credential log yet — it comes with a newer image", {
            remedy: lifecycleTo('reset', 'move it to the current image'),
          });
        }
        throw e;
      });
      // Counted records (sealed's own inference key) head the log; the last
      // n of the rest follow.
      const recs = [...all.filter((r) => r.count), ...all.filter((r) => !r.count).slice(-n)];
      if (io.json) return emitOk({ sealId, audit: recs });
      for (const l of renderAudit(recs)) io.out(l);
      return;
    }
    default:
      throw new CliError('BAD_FLAG', `unknown cred subcommand "${sub}"`, { remedy: CRED_USAGE });
  }
}

/**
 * In an agent's session: put each request the agent is waiting on in front of
 * the owner as it comes up, take the answer, and return what to tell the
 * agent so it carries on — sent as the owner's next message. A request the
 * owner leaves for later goes into `later` and is not offered again in this
 * session (`/cred pending` still lists it).
 */
export async function answerPending(
  ag: AgenticID,
  sealId: Hash,
  io: CredIO & { ask(q: string): Promise<string> },
  opts: { agentUrl?: string; later: Set<string>; tokenize(line: string): string[]; signal?: AbortSignal; pollMs?: number; loginWaitMs?: number; askedBy?(authReqId: string): string | undefined; route?(authReqId: string, text: string): boolean },
): Promise<string[]> {
  const cred = ag.credentials;
  const at = opts.agentUrl ? { agentUrl: opts.agentUrl } : undefined;
  // An agent that cannot be asked (not running yet, say) has nothing to decide.
  const open = (await cred.pending(sealId, at).catch(() => [])).filter((p) => p.status === 'pending' && !opts.later.has(p.auth_req_id));
  if (!open.length) return [];
  const tell: string[] = [];
  for (const p of open) {
    const say = (text: string): void => { if (!opts.route?.(p.auth_req_id, text)) tell.push(text); };
    try {
      // Read again for each request: an answer to the one before may have
      // changed them.
      const defs = (await cred.get(sealId)).definitions;
      // Whatever the agent printed before is not carried into the prompt: a
      // soft terminal reset (margins, modes, character sets, attributes) and
      // the default colours and palette back (OSC 104, 110-112).
      io.raw?.('\x1b[!p\x1b[0m\x1b]104\x1b\\\x1b]110\x1b\\\x1b]111\x1b\\\x1b]112\x1b\\');
      io.out('');
      // The agent's words first, so that what follows them, up to the
      // prompt, is the CLI's own.
      if (p.reason) io.out(`the agent says: ${printable(JSON.stringify(p.reason))}`);
      io.out(`⚑ the agent asks to ${p.op === 'reveal' ? `read the value of ${p.name}` : p.op === 'login' ? `be connected to ${printable(p.params?.url ?? 'an MCP server')} as ${p.name}`
        : p.op === 'add' && p.params?.site ? `keep its browser's login to ${printable(p.params.site)} across restarts, as the web login ${p.name}` : `get a credential named ${p.name}`}`);
      const by = opts.askedBy?.(p.auth_req_id);
      if (by) io.out(`  asked by ${printable(by)}`);
      for (const l of factLines(p)) io.out(l);
      const later = (): void => {
        opts.later.add(p.auth_req_id);
        io.out(`  left for later — ${agentCmd('cred', 'pending')} lists it`);
      };
      const refuse = async (): Promise<void> => {
        await cred.deny(sealId, p.auth_req_id, at);
        say(`[cred] I refused your request to ${p.op} ${p.name}.`);
      };
      if (p.op === 'reveal') {
        // "Always" is for the owner's own entries; a derived token is allowed
        // through the entry it came from.
        const owned = defs.some((d) => d.name === p.name);
        const a = (await io.ask(`  read ${p.name}? [y] allow once${owned ? '  [a] always allow' : ''}  [n] refuse  [Enter] later: `)).trim().toLowerCase();
        if (a === 'y') {
          await cred.approveOnce(sealId, p.auth_req_id, at);
          say(`[cred] I approved your request to read ${p.name}, this once. Send the same reveal request again.`);
        } else if (a === 'a' && owned) {
          const out = await cred.setAllowReveal(sealId, p.name, true, at);
          if (out.pushWarning) {
            io.out(`  stored, but the running agent did not take it: ${out.pushWarning} — it applies on the next boot`);
            say(`[cred] I allowed you to read ${p.name} without asking; it applies once you are restarted.`);
          } else say(`[cred] You may read ${p.name} without asking from now on. Send the same reveal request again.`);
        } else if (a === 'n') await refuse();
        else later();
      } else if (p.op === 'add') {
        // An existing entry is the owner's to change, with `set` itself: the
        // agent's request does not move it.
        if (defs.some((d) => d.name === p.name)) {
          io.out(`  ${p.name} is already set; to change it, run: ${agentCmd('cred', `set ${p.name} …`)}`);
          const a = (await io.ask(`  [n] refuse  [Enter] later: `)).trim().toLowerCase();
          if (a === 'n') await refuse();
          else later();
          continue;
        }
        const site = p.params?.site;
        const a = (await io.ask(site
          ? `  add the web login ${p.name} for ${printable(site)}? [s] add it (the agent saves its own login)  [c] add it and log in yourself now  [n] refuse  [Enter] later: `
          : `  add ${p.name}? [s] set it now  [n] refuse  [Enter] later: `)).trim().toLowerCase();
        if (site && (a === 's' || a === 'c') && !(await cred.get(sealId)).definitions.some((d) => d.name === p.name)) {
          if (a === 's') {
            await credOp(ag, sealId, ['set', p.name, `site=${site}`], { ...io, wait: false }, opts.agentUrl);
            say(`[cred] I added the web login ${p.name} for ${site}; save your login into it with browser_session_save.`);
            continue;
          }
          // The owner logs in now: in a browser on this computer, or on the
          // standby page, waited for (Ctrl-C or Esc stops the wait). The agent
          // is told what came of it, not what was meant.
          const entry = async () => (await cred.loaded(sealId, at).catch(() => undefined))?.entries.find((e) => e.name === p.name);
          const before = await entry();
          await credOp(ag, sealId, ['connect', p.name, `site=${site}`], { ...io, wait: true }, opts.agentUrl);
          const now = await entry();
          const loggedIn = !!now?.logged_in_at && now.logged_in_at !== before?.logged_in_at && now.saved_by === 'owner';
          say(loggedIn
            ? `[cred] I added the web login ${p.name} for ${site} and logged you in there.`
            : `[cred] I added the web login ${p.name} for ${site}, but I have not logged in to it yet: do not count on it until GET /credentials lists it logged in.`);
          continue;
        }
        // Checked again as the answer comes: an entry set meanwhile is not
        // the agent's request to change.
        if (a === 's' && (await cred.get(sealId)).definitions.some((d) => d.name === p.name)) {
          io.out(`  ${p.name} was set meanwhile; to change it, run: ${agentCmd('cred', `set ${p.name} …`)}`);
          later();
        } else if (a === 's') {
          let args = p.params?.preset ? [`preset=${p.params.preset}`] : [];
          if (!args.length) {
            const how = (await io.ask(`  how may ${p.name} be used? (preset=<name>, or host=… header='Name: … {v}' …; cred presets lists them): `)).trim();
            args = opts.tokenize(how);
          }
          await credOp(ag, sealId, ['set', p.name, ...args], io, opts.agentUrl);
          say(`[cred] I added the credential ${p.name}; it is in GET /credentials now.`);
        } else if (a === 'n') await refuse();
        else later();
      } else if (p.op === 'login') {
        const url = p.params?.url;
        // An existing connection is the owner's to point elsewhere, with
        // `connect` itself: the agent's request does not change its server.
        const existing = defs.find((d) => d.name === p.name)?.mcp?.url;
        if (url && existing && existing !== url) {
          io.out(`  ${p.name} is connected to ${printable(existing)}; the agent asks for ${printable(url)}.`);
          io.out(`  To change it, run: ${agentCmd('cred', `connect ${p.name} <url>`)}`);
          const a = (await io.ask(`  [n] refuse  [Enter] later: `)).trim().toLowerCase();
          if (a === 'n') await refuse();
          else later();
          continue;
        }
        let host = '';
        try {
          const u = url ? new URL(url) : undefined;
          if (u && u.protocol === 'https:' && !u.username && !u.password) host = u.host;
        } catch {
          host = '';
        }
        const a = host ? (await io.ask(`  connect ${p.name} to ${printable(host)}? [c] connect now  [n] refuse  [Enter] later: `)).trim().toLowerCase() : '';
        const moved = async (): Promise<boolean> => {
          const now = (await cred.get(sealId)).definitions.find((d) => d.name === p.name)?.mcp?.url;
          return !!now && now !== url;
        };
        if (a === 'c' && url && (await moved())) {
          io.out(`  ${p.name} was connected elsewhere meanwhile; to change it, run: ${agentCmd('cred', `connect ${p.name} <url>`)}`);
          later();
        } else if (a === 'c' && url) {
          const before = (await cred.loaded(sealId, at)).entries.find((e) => e.name === p.name)?.logged_in_at;
          await credOp(ag, sealId, ['connect', p.name, url], { ...io, wait: false }, opts.agentUrl);
          io.out('  waiting for the connection to complete (Esc stops waiting, not the login)…');
          const deadline = Date.now() + (opts.loginWaitMs ?? 10 * 60_000);
          let done = false;
          while (!done && Date.now() < deadline && !opts.signal?.aborted) {
            await new Promise((r) => setTimeout(r, opts.pollMs ?? 3000));
            const now = (await cred.loaded(sealId, at).catch(() => undefined))?.entries.find((e) => e.name === p.name)?.logged_in_at;
            done = !!now && now !== before;
          }
          if (done) {
            io.out(`  connected: the agent uses [[credential:${p.name}]]`);
            say(`[cred] I connected you: ${p.name} is in GET /credentials now.`);
          } else later();
        } else if (a === 'n') await refuse();
        else later();
      }
    } catch (e) {
      // Cancelled (Ctrl-C or Esc at a question): this request and the ones
      // after it wait; the answers already given still go to the agent.
      if (isCancelled(e)) {
        for (const q of open.slice(open.indexOf(p))) opts.later.add(q.auth_req_id);
        io.out(`  left for later — ${agentCmd('cred', 'pending')} lists them`);
        return tell;
      }
      // One request that could not be answered does not lose the answers
      // to the others: it is left for later and the owner is told why.
      io.out(`  could not answer: ${printable(e instanceof Error ? e.message : String(e))}`);
      opts.later.add(p.auth_req_id);
    }
  }
  return tell;
}

/**
 * The `cred` subcommands that take no agent: `pending` (counts across every
 * agent the wallet owns), `notify`, and `presets` (no wallet needed: `ag`
 * may be undefined for it). Returns false for anything else.
 */
export async function credOwnerOp(ag: AgenticID | undefined, args: string[], io: CredIO): Promise<boolean> {
  const [sub, arg] = args;
  if (sub === 'presets') {
    if (io.json) emitOk({ presets: CRED_PRESETS });
    else for (const l of renderPresets()) io.out(l);
    return true;
  }
  if (!ag) return false;
  if (sub === 'pending') {
    // The attestor keeps each agent's count from its status reports.
    const rows = (await ag.credentials.pendingCounts()).filter((r) => r.pending > 0);
    if (io.json) {
      emitOk({ agents: rows });
      return true;
    }
    if (!rows.length) io.out('nothing waiting on any of your agents');
    for (const r of rows) io.out(`${r.agent_id ?? r.seal_id.slice(0, 12)}  ${r.pending} waiting   (cred ${r.agent_id ?? r.seal_id} pending)`);
    return true;
  }
  if (sub === 'notify') {
    let out: { email: string | null; enabled: boolean };
    if (arg === undefined) out = await ag.credentials.notifyAddress();
    else if (/^(off|none|stop)$/i.test(arg)) out = await ag.credentials.setNotifyAddress(null);
    else if (/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(arg)) out = await ag.credentials.setNotifyAddress(arg);
    else throw new CliError('BAD_FLAG', `not an email address: "${arg}"`, { remedy: 'cred notify you@example.com   |   cred notify off' });
    if (io.json) {
      emitOk(out);
      return true;
    }
    io.out(out.email ? `credential requests are emailed to ${out.email}` : 'no notification address set');
    if (!out.enabled) io.out('note: this attestor does not send email; check `cred pending` instead');
    return true;
  }
  return false;
}

/**
 * Read a value without echoing it: all of stdin when it is piped, otherwise
 * a raw-mode prompt on the terminal that shows `*` per character.
 */
export async function readSecret(prompt: string): Promise<string> {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const c of stdin) chunks.push(c as Buffer);
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }
  process.stderr.write(prompt);
  stdin.setRawMode(true);
  stdin.resume();
  return new Promise((resolve, reject) => {
    let buf = '';
    const done = () => {
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
    };
    const onData = (d: Buffer) => {
      for (const ch of d.toString('utf8')) {
        if (ch === '\r' || ch === '\n') { done(); resolve(buf); return; }
        if (ch === '\u0003' || ch === '\u0004') { done(); reject(cancelled()); return; }
        if (ch === '\u007f' || ch === '\b') {
          if (buf) { buf = [...buf].slice(0, -1).join(''); process.stderr.write('\b \b'); }
          continue;
        }
        if (ch < ' ') continue;
        buf += ch;
        process.stderr.write('*');
      }
    };
    stdin.on('data', onData);
  });
}
