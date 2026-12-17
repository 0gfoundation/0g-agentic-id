import type { Address, Hex, WalletClient } from 'viem';
import { getAddress, toHex } from 'viem';
import type { RuntimeBinding } from './Operators';
import type { EIP1193Provider } from './DelegationLogin';
import { b64encode } from './AttestorClient';
import { webcrypto } from './webcrypto';

export interface SandboxGrantInfo {
  owner: string;
  grantee: string;
  actions: string[];
  valid_until: number;
  created_at: number;
}

export interface SandboxGrantStatus {
  grantee: string;
  grant: SandboxGrantInfo | null;
}

export class SandboxGrantUnavailableError extends Error {
  constructor(message = 'this attestor does not accept sandbox grants: GET /config carries no sandbox_grantee') {
    super(message);
    this.name = 'SandboxGrantUnavailableError';
  }
}

export class SandboxGrantMissingError extends Error {
  readonly code = 'sandbox_grant_missing';
  constructor(
    readonly grantee: string,
    readonly action: 'start' | 'stop' | 'reset',
    message: string,
  ) {
    super(message);
    this.name = 'SandboxGrantMissingError';
  }
}

export function sandboxGrantMissingRefusal(body: string): boolean {
  try {
    const parsed = JSON.parse(body) as { error?: { code?: unknown; message?: unknown } };
    if (parsed?.error?.code === 'sandbox_grant_missing') return true;
    if (typeof parsed?.error?.message === 'string' && parsed.error.message.startsWith('sandbox_grant_missing')) return true;
    return false;
  } catch {
    return body.startsWith('sandbox_grant_missing');
  }
}

export interface SandboxCanonicalInput {
  action: string;
  resourceId: string;
  payload: Record<string, unknown>;
  provider?: string;
  ttlSec: number;
  agenticBinding?: RuntimeBinding;
  now?: number;
  nonce?: string;
}

function randNonce(): string {
  const buf = webcrypto('AgentDNA SDK').getRandomValues(new Uint8Array(16));
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function sandboxCanonical({
  action,
  resourceId,
  payload,
  provider,
  ttlSec,
  agenticBinding,
  now,
  nonce,
}: SandboxCanonicalInput): string {
  return JSON.stringify({
    action,
    ...(agenticBinding ? { agentic_id: agenticBinding } : {}),
    expires_at: (now ?? Math.floor(Date.now() / 1000)) + ttlSec,
    nonce: nonce ?? randNonce(),
    payload,
    ...(provider ? { provider } : {}),
    resource_id: resourceId,
  });
}

export interface EnsureSandboxGrantOptions {
  attestorUrl: string;
  provider?: EIP1193Provider;
  walletClient?: Pick<WalletClient, 'account' | 'signMessage'>;
  owner?: Address;
  actions?: ('start' | 'stop')[];
  now?: number;
}

export interface EnsureSandboxGrantResult {
  grantee: Address;
  prompted: boolean;
}

const GRANT_MIN_REMAINING_SEC = 60;

export async function ensureSandboxGrant(opts: EnsureSandboxGrantOptions): Promise<EnsureSandboxGrantResult> {
  const base = opts.attestorUrl.replace(/\/$/, '');
  const cfgRes = await fetch(`${base}/config`, { signal: AbortSignal.timeout(10_000) });
  if (!cfgRes.ok) throw new Error(`GET /config: HTTP ${cfgRes.status}`);
  const cfg = await cfgRes.json() as { sandbox_grantee?: string | null; sandbox_provider_addr?: string };
  if (!cfg.sandbox_grantee) throw new SandboxGrantUnavailableError();
  const grantee = cfg.sandbox_grantee;
  const wanted = opts.actions ?? ['start', 'stop'];
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  let owner = opts.owner ?? opts.walletClient?.account?.address as Address | undefined;
  if (!owner && opts.provider) {
    const accounts = (await opts.provider.request({ method: 'eth_requestAccounts' })) as string[];
    if (!accounts?.length) throw new Error('ensureSandboxGrant: the wallet returned no account');
    owner = accounts[0] as Address;
  }
  if (!owner) throw new Error('ensureSandboxGrant: pass owner, a walletClient with an account, or a provider');
  owner = getAddress(owner);
  const statusRes = await fetch(`${base}/sandbox-grant?owner=${owner}`, { signal: AbortSignal.timeout(10_000) });
  if (!statusRes.ok) throw new Error(`GET /sandbox-grant: HTTP ${statusRes.status}`);
  const status = await statusRes.json() as SandboxGrantStatus;
  const grant = status.grant;
  const covering = grant
    && wanted.every((a) => grant.actions?.includes(a))
    && (grant.valid_until === 0 || grant.valid_until > now + GRANT_MIN_REMAINING_SEC);
  if (covering) return { grantee: grantee as Address, prompted: false };
  if (!opts.walletClient && !opts.provider) {
    throw new Error('ensureSandboxGrant: pass a provider or a walletClient to sign the grant');
  }
  const message = sandboxCanonical({
    action: 'grant',
    resourceId: grantee,
    payload: { actions: wanted, valid_until: 0 },
    provider: cfg.sandbox_provider_addr,
    ttlSec: 180,
    now,
  });
  const signature = opts.walletClient
    ? await opts.walletClient.signMessage({ account: opts.walletClient.account ?? owner, message })
    : await (opts.provider as EIP1193Provider).request({ method: 'personal_sign', params: [toHex(message), owner] }) as Hex;
  const res = await fetch(`${base}/sandbox-grant`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      sandbox_envelope: {
        wallet_address: owner,
        signed_message_b64: b64encode(message),
        wallet_signature: signature,
      },
    }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`POST /sandbox-grant failed: HTTP ${res.status} ${body}`);
  }
  return { grantee: grantee as Address, prompted: true };
}
