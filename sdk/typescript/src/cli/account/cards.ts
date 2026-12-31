/**
 * @file cards.ts
 * @description The storage cards that the CLI gives. A wallet signs in at the
 * 0G account service, its account offers a card to an agent's storage account,
 * and the agent takes it through the attestor (`ag.storage`). The SDK and the
 * attestor know the storage account and the offer, and nothing of who pays.
 */

import { StorageCardRefusedError } from '../../AgentStorage';
import type { AgentStorageStatus, StorageCallOpts, StorageConfig } from '../../AgentStorage';
import { cleanCell } from '../commands/cells';
import { AccountService, type AccountRow, type AccountServiceWallet, type Sponsorship } from './service';

export interface AccountServiceAt {
  url: string;
  signinDomain: string;
}

const KNOWN: Record<number, AccountServiceAt> = {
  16602: { url: 'https://galileo-account-server.0g.ai', signinDomain: 'galileo-account.0g.ai' },
};

/** An account service and the network it is for. */
export interface AccountServiceOnChain {
  service: AccountServiceAt;
  chainId: number;
}

/** GET /config, as far as an account service is looked up by it. */
export type AttestorTerms = { chain_id?: unknown; storage?: StorageConfig | null } | null;

/** What a card needs of the SDK's client. */
export interface CardAgent {
  attestorConfig(): Promise<AttestorTerms>;
  storage: {
    status(sealId: `0x${string}`, opts?: StorageCallOpts): Promise<AgentStorageStatus>;
    open(sealId: `0x${string}`, opts?: StorageCallOpts): Promise<AgentStorageStatus>;
    accept(sealId: `0x${string}`, offerId: string, opts?: StorageCallOpts): Promise<AgentStorageStatus>;
  };
}

/** Whose 0G account pays: the one that `wallet` signs in to. */
export interface CardGiver {
  wallet: AccountServiceWallet;
  /** Another account of that wallet's user than its personal one. */
  from?: string;
  /** Another account service than the one known for the chain. */
  service?: AccountServiceAt;
}

/** A giver signed in ahead of a deploy (signInGiver): kept in memory, for the
 *  next giveCard. */
export interface GiverSignIn {
  readonly url: string;
  readonly address: string;
  readonly session: string;
  readonly accountId: string;
  /** The wallet had no account: this sign-in opened one. */
  readonly created: boolean;
}

export type CardStep = 'read' | 'signin' | 'slow' | 'opened' | 'change' | 'offer' | 'accept';

export interface GiveCardOpts {
  capMicros?: number;
  /** A sign-in that is on its way already (signInGiver). */
  signedIn?: GiverSignIn | Promise<GiverSignIn>;
  onStep?: (step: CardStep, detail?: { fromMicros: number; toMicros: number }) => void;
  wholeLimitMs?: number;
}

const WHOLE_LIMIT_MS = 60_000;
const RUNWAY_SECS_WHEN_REPLACING = 7 * 86400;

/** The account service a wallet signs in at. A sign-in opens the whole 0G
 *  account, so it is one this program knows or the user set, never one that
 *  only an attestor names; which one goes by the attestor's network. */
export async function accountServiceOf(
  ag: { attestorConfig(): Promise<AttestorTerms> },
  own?: AccountServiceAt | null,
): Promise<AccountServiceOnChain & { storage: StorageConfig | null }> {
  const settings = await ag.attestorConfig().catch(() => null);
  if (!settings) throw new Error('the attestor could not be reached; nothing was signed');
  const chainId = Number(settings.chain_id);
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('the attestor does not name its network; nothing was signed');
  const service = own ?? KNOWN[chainId];
  if (!service) throw new Error('no 0G account service is known for this network');
  const storage = settings.storage ?? null;
  if (storage?.account_url && !sameService(storage.account_url, service.url)) {
    throw new Error(`this attestor works with the 0G account service ${cleanCell(storage.account_url)}, but this would sign in at ${service.url}; nothing was signed`);
  }
  return { service, chainId, storage };
}

/** Refuses whatever would sign for nothing. */
async function termsOf(ag: CardAgent, giver: CardGiver): Promise<{ cfg: StorageConfig; service: AccountServiceAt; chainId: number }> {
  const { service, chainId, storage: cfg } = await accountServiceOf(ag, giver.service);
  if (!cfg) throw new Error('this attestor does not take storage allowances');
  return { cfg, service, chainId };
}

async function signInAt(service: AccountServiceAt, chainId: number, giver: CardGiver, deadline: { at: number }, slow?: () => void): Promise<GiverSignIn> {
  const svc = new AccountService(service.url, { wallet: giver.wallet, slow });
  const { session, created } = await svc.signIn(service.signinDomain, chainId, deadline);
  const payer = await payingAccountOf(svc, session, giver.from, deadline);
  return { url: service.url, address: giver.wallet.account.address, session, accountId: payer.id, created };
}

/** Signs the giver in ahead of a giveCard, for a card that has to be there
 *  soon after a deploy: a sign-in needs no agent. Hand the promise to giveCard
 *  as `signedIn`; what failed here, or does not fit there, is done again, so
 *  it may fail unseen until then. */
export function signInGiver(ag: CardAgent, giver: CardGiver, wholeLimitMs: number = WHOLE_LIMIT_MS): Promise<GiverSignIn> {
  const signing = termsOf(ag, giver)
    .then(({ service, chainId }) => signInAt(service, chainId, giver, { at: Date.now() + wholeLimitMs }));
  signing.catch(() => undefined);
  return signing;
}

export async function giveCard(ag: CardAgent, sealId: `0x${string}`, giver: CardGiver, opts: GiveCardOpts = {}): Promise<AgentStorageStatus> {
  const deadline = { at: Date.now() + (opts.wholeLimitMs ?? WHOLE_LIMIT_MS) };
  const signedIn = Promise.resolve(opts.signedIn).catch(() => undefined);
  const { cfg, service, chainId } = await termsOf(ag, giver);
  const cap = checkedCap(opts.capMicros ?? cfg.card_micros ?? 1_000_000);
  const step = opts.onStep;
  step?.('read');
  let s = await ag.storage.status(sealId, { deadline });
  if (!s.account) {
    s = await ag.storage.open(sealId, { deadline });
    if (!s.account) throw new Error('the attestor answered no storage account');
  }
  step?.('signin');
  const ahead = await signedIn;
  const fits = ahead && ahead.url === service.url && ahead.address.toLowerCase() === giver.wallet.account.address.toLowerCase()
    && (giver.from === undefined || giver.from === ahead.accountId);
  const { session, accountId: payer, created } = fits ? ahead : await signInAt(service, chainId, giver, deadline, () => step?.('slow'));
  if (created) step?.('opened');
  const svc = new AccountService(service.url, { wallet: giver.wallet });
  const beneficiary = s.account;
  const [cards, balances] = await Promise.all([
    svc.sponsorships(session, payer, deadline),
    svc.balance(session, payer, deadline),
  ]);
  const mineLive = cards.find((c) => c.status === 'active' && forStorage(c, beneficiary));
  if (s.state === 'active' && mineLive) {
    if (mineLive.capMicros === cap) return s;
    step?.('change', { fromMicros: mineLive.capMicros, toMicros: cap });
    await svc.changeCap(session, mineLive.id, cap, deadline);
    return await ag.storage.status(sealId, { deadline });
  }
  const payingBalance = balances.find((b) => b.product === 'storage');
  if (!payingBalance || payingBalance.spendableMicros <= 0) {
    throw new StorageCardRefusedError('sponsor_unfunded', s, 'the 0G account that pays for this storage has nothing spendable');
  }
  const replacing = s.state === 'other' || s.state === 'ending' || (s.state === 'active' && !mineLive);
  if (replacing && payingBalance.runwaySecs !== null && payingBalance.runwaySecs < RUNWAY_SECS_WHEN_REPLACING) {
    throw new StorageCardRefusedError(
      'runway', s,
      `the old card is given up on the way, so the 0G account that pays has to last seven days; its runway is ${payingBalance.runwaySecs}s`,
    );
  }
  step?.('offer');
  const offerId = await offerTheCard(svc, session, payer, beneficiary, cap, deadline, cards);
  step?.('accept');
  return await ag.storage.accept(sealId, offerId, { deadline });
}

/** The offer alone, for whoever pays for somebody else's agent: the owner
 *  takes it. Nothing is accepted here. */
export async function offerStorageCard(ag: CardAgent, p: {
  account: string;
  capMicros: number;
  giver: CardGiver;
  onStep?: (step: CardStep) => void;
}): Promise<{ offerId: string }> {
  if (!p.account) throw new Error('offerStorageCard: account is required');
  const cap = checkedCap(p.capMicros);
  const { service, chainId } = await accountServiceOf(ag, p.giver.service);
  const deadline = { at: Date.now() + WHOLE_LIMIT_MS };
  const { session, accountId: payer, created } = await signInAt(service, chainId, p.giver, deadline, () => p.onStep?.('slow'));
  if (created) p.onStep?.('opened');
  const svc = new AccountService(service.url, { wallet: p.giver.wallet });
  return { offerId: await offerTheCard(svc, session, payer, p.account, cap, deadline) };
}

function checkedCap(cap: number): number {
  if (!Number.isSafeInteger(cap) || cap <= 0) throw new Error(`capMicros must be a whole number above 0, got ${String(cap)}`);
  return cap;
}

function sameService(a: string, b: string): boolean {
  const strip = (u: string) => u.trim().replace(/\/+$/, '').toLowerCase();
  return strip(a) === strip(b);
}

async function payingAccountOf(svc: AccountService, session: string, from: string | undefined, deadline?: { at: number }): Promise<AccountRow> {
  const rows = await svc.accounts(session, deadline);
  const chosen = from !== undefined
    ? rows.find((r) => r.id === from)
    : rows.find((r) => r.kind === 'personal' && r.role === 'owner');
  if (!chosen) {
    throw new Error(from !== undefined
      ? `the 0G account ${from} is not one of this wallet's accounts`
      : 'this wallet has no personal 0G account to pay from');
  }
  if (chosen.status !== 'active' || chosen.role !== 'owner') {
    throw new Error(`the 0G account ${chosen.id} is ${chosen.status}, role ${chosen.role}; a card can only be given from an active account of an owner`);
  }
  return chosen;
}

function forStorage(card: Sponsorship, beneficiary: string): boolean {
  return card.beneficiaryId === beneficiary && card.products.includes('storage');
}

async function openOfferOf(svc: AccountService, session: string, payer: string, beneficiary: string, deadline?: { at: number }): Promise<Sponsorship | undefined> {
  const cards = await svc.sponsorships(session, payer, deadline);
  return cards.find((c) => c.status === 'offered' && forStorage(c, beneficiary));
}

async function offerTheCard(
  svc: AccountService,
  session: string,
  payer: string,
  beneficiary: string,
  capMicros: number,
  deadline?: { at: number },
  cards?: Sponsorship[],
): Promise<string> {
  const open = cards
    ? cards.find((c) => c.status === 'offered' && forStorage(c, beneficiary))
    : await openOfferOf(svc, session, payer, beneficiary, deadline);
  if (open) {
    if (open.capMicros === capMicros) return open.id;
    await svc.withdraw(session, open.id, deadline);
  }
  try {
    return (await svc.offer(session, { sponsorId: payer, beneficiaryId: beneficiary, capMicros }, deadline)).id;
  } catch (e) {
    if ((e as { status?: number; code?: string }).status !== 409 || (e as { code?: string }).code !== 'offer_pending') throw e;
    const again = await openOfferOf(svc, session, payer, beneficiary, deadline);
    if (!again || !forStorage(again, beneficiary)) throw e;
    if (again.capMicros === capMicros) return again.id;
    await svc.withdraw(session, again.id, deadline);
    return (await svc.offer(session, { sponsorId: payer, beneficiaryId: beneficiary, capMicros }, deadline)).id;
  }
}
