import { getAddress, getTypesForEIP712Domain, isAddress, type Address, type Hex, type WalletClient } from 'viem';
import {
  OPERATOR_ALLOWED,
  OPERATOR_MAX_AGENTS,
  delegationTypedData,
  listedDelegationOf,
  parseDelegationRecord,
  verifyDelegationSignature,
  type DelegationDomain,
  type DelegationRecord,
  type ListedDelegation,
} from './Delegations';
import { webcrypto } from './webcrypto';

export interface EIP1193Provider {
  request(args: { method: string; params?: unknown[] | object }): Promise<unknown>;
}

export type TypedDataSigner = Pick<WalletClient, 'signTypedData'> & { readonly account?: WalletClient['account'] };

export interface RecordSigner {
  provider?: EIP1193Provider;
  walletClient?: TypedDataSigner;
}

export function randHex(bytes: number): Hex {
  const buf = webcrypto('AgentDNA SDK').getRandomValues(new Uint8Array(bytes));
  return `0x${Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')}` as Hex;
}

export async function recordOwner(
  signer: RecordSigner,
  owner: Address | undefined,
  refuse: (why: string) => never,
): Promise<Address> {
  if (owner) return getAddress(owner);
  if (signer.walletClient?.account) return getAddress(signer.walletClient.account.address);
  if (signer.provider) {
    const accounts = (await signer.provider.request({ method: 'eth_requestAccounts' })) as string[];
    if (!Array.isArray(accounts) || typeof accounts[0] !== 'string' || !isAddress(accounts[0])) refuse('the provider named no account');
    return getAddress(accounts[0]);
  }
  return refuse('a provider or walletClient is required to sign the record');
}

export async function walletSignRecord(
  signer: RecordSigner,
  owner: Address,
  typedData: ReturnType<typeof delegationTypedData>,
  what: string,
): Promise<Hex> {
  if (signer.walletClient) {
    const own = signer.walletClient.account;
    const account = own && getAddress(own.address) === getAddress(owner) ? own : owner;
    return signer.walletClient.signTypedData({ account, ...typedData });
  }
  if (signer.provider) {
    const wire = JSON.stringify(
      { ...typedData, types: { EIP712Domain: getTypesForEIP712Domain({ domain: typedData.domain }), ...typedData.types } },
      (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
    );
    return (await signer.provider.request({
      method: 'eth_signTypedData_v4',
      params: [owner, wire],
    })) as Hex;
  }
  throw new Error(`${what}: a provider or walletClient is required to sign the record`);
}

export async function registerDelegation(attestorUrl: string, record: DelegationRecord, signature: Hex): Promise<ListedDelegation> {
  const parsed = parseDelegationRecord(record);
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw new Error('registerDelegation: signature must be the owner\'s 65-byte 0x-hex signature');
  }
  const res = await fetch(`${attestorUrl.replace(/\/$/, '')}/delegations`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ record: parsed, signature }),
    signal: AbortSignal.timeout(10_000),
  });
  const text = await res.text().catch(() => '');
  if (!res.ok) {
    const refusal = refusalCodeOf(text);
    throw Object.assign(new Error(`/delegations failed: HTTP ${res.status} ${text}`), { httpStatus: res.status, httpWhat: '/delegations', httpBody: text, ...(refusal ? { code: refusal, httpErrorCode: refusal } : {}) });
  }
  return listedDelegationOf(JSON.parse(text));
}

function refusalCodeOf(text: string): string | undefined {
  try {
    const code = (JSON.parse(text) as { error?: { code?: unknown } }).error?.code;
    return typeof code === 'string' ? code : undefined;
  } catch {
    return undefined;
  }
}

export interface CreateOperatorRecordOptions extends RecordSigner {
  attestorUrl: string;
  owner?: Address;
  domain: DelegationDomain;
  holder: Address;
  agents: readonly Hex[];
  permissions: readonly string[];
  expiresAt?: number;
  now?: number;
}

export interface IssuedDelegation {
  record: DelegationRecord;
  signature: Hex;
}

const isSealId = (value: unknown): value is Hex => typeof value === 'string' && /^0x[0-9a-fA-F]{64}$/.test(value);

export async function createOperatorRecord(opts: CreateOperatorRecordOptions): Promise<IssuedDelegation> {
  function refuse(why: string): never {
    throw new Error(`createOperatorRecord: ${why}`);
  }
  if (!Array.isArray(opts.agents) || opts.agents.length === 0) refuse('an operator record lists at least one agent');
  if (!opts.agents.every(isSealId)) refuse('agents are seal ids, 0x-prefixed 32-byte hex');
  const listed = new Set<string>();
  for (const agent of opts.agents) {
    const key = agent.toLowerCase();
    if (listed.has(key)) refuse(`an operator record lists each agent once: ${agent} twice`);
    listed.add(key);
  }
  if (opts.agents.length > OPERATOR_MAX_AGENTS) refuse(`an operator record lists at most ${OPERATOR_MAX_AGENTS} agents; got ${opts.agents.length}`);
  const outside = opts.permissions.filter((p) => !(OPERATOR_ALLOWED as readonly string[]).includes(p));
  if (outside.length > 0) {
    refuse(`a permission outside operator_allowed (${OPERATOR_ALLOWED.join(', ')}): ${outside.map((p) => JSON.stringify(p)).join(', ')}; an operator record never carries credentials`);
  }
  if (typeof opts.holder !== 'string' || !isAddress(opts.holder) || /^0x0{40}$/i.test(opts.holder)) refuse('holder must be a nonzero wallet address');
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(now) || now <= 0) refuse('now must be unix seconds');
  const expiresAt = opts.expiresAt ?? 0;
  if (!Number.isSafeInteger(expiresAt) || expiresAt < 0 || (expiresAt !== 0 && expiresAt <= now)) {
    refuse('expiresAt must be 0 (no limit) or a Unix time in the future');
  }
  const base = opts.attestorUrl.replace(/\/$/, '');
  const holder = getAddress(opts.holder);
  for (const agent of opts.agents) {
    const res = await fetch(`${base}/deployment/${agent}`, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) refuse(`agent ${agent}: GET /deployment failed: HTTP ${res.status} ${await res.text().catch(() => '')}`);
    const row = (await res.json()) as { agent_seal_addr?: unknown };
    const agentSeal = row.agent_seal_addr;
    if (typeof agentSeal !== 'string' || !isAddress(agentSeal)) refuse(`agent ${agent}: its deployment row carries no agentSeal address, so the holder cannot be told apart from the agent`);
    if (getAddress(agentSeal) === holder) refuse(`holder ${holder} is agent ${agent}'s agentSeal address; the holder signs requests and is never an agentSeal`);
  }
  const owner = await recordOwner(opts, opts.owner, refuse);
  const record: DelegationRecord = {
    owner,
    holder,
    kind: 'operator',
    agents: [...opts.agents],
    permissions: [...opts.permissions],
    expires_at: expiresAt,
    issued_at: now,
    id: randHex(32),
  };
  const signature = await walletSignRecord(opts, owner, delegationTypedData(record, opts.domain), 'createOperatorRecord');
  if (typeof signature !== 'string' || !/^0x[0-9a-f]{130}$/i.test(signature)) refuse('the wallet answered a malformed signature');
  const verified = await verifyDelegationSignature(record, signature as Hex, opts.domain);
  if (!verified.allow) refuse(`the wallet's signature does not recover to the owner (${verified.refusal})`);
  const registered = await registerDelegation(opts.attestorUrl, record, signature as Hex);
  if (registered.record.id.toLowerCase() !== record.id.toLowerCase()) {
    refuse(`the attestor answered with another record (${registered.record.id}, not ${record.id})`);
  }
  return { record: parseDelegationRecord(record), signature: signature as Hex };
}
