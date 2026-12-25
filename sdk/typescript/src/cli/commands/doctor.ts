/**
 * @file doctor.ts
 * @description `0g-agentdna doctor` — six-point environment health check
 * (spec v0.03 §3.1): attestor, RPC, wallet, gas, trust-root ack, sandbox
 * balance. ALL six checks are always reported (pass/fail/skip) so even a
 * broken environment yields the full picture; a check whose prerequisite
 * failed is marked `skip`, never crashes the run.
 *
 * Exit: 0 when everything passes; 3 otherwise (the aggregated error takes
 * the FIRST failing check's code + remedy, and `details.checks` carries all
 * six results for machine consumers).
 */

import { createPublicClient, http, formatEther, type PublicClient } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { MIN_SANDBOX_BALANCE_WEI, type AgenticID } from '../../AgenticID';
import { RPC_URL } from '../../constants';
import { attestorUnreachable, buildClient } from '../sdk';
import { renamedAttestor } from '../config';
import { attestorUrlRemedy } from '../env';
import { grantCoversAction } from '../../SandboxGrant';
import { CliError, currentSurface, shellStep, shellTo, type ErrorCode } from '../errors';
import { explainError, ogShown } from '../plain';
import { emitOk, print } from '../envelope';
import type { CommandContext } from '../types';

type Status = 'pass' | 'fail' | 'skip';

/** One check's result — serialized as-is under `details.checks` / `data.checks`. */
interface Check {
  name: string;
  status: Status;
  detail: string;
  remedy?: string;
  /** Present on fail; the aggregated CliError uses the first fail's code. */
  code?: ErrorCode;
}

/** GET a JSON document with a hard timeout (a hung attestor must not hang doctor). */
async function fetchJson(url: string, timeoutMs = 10_000): Promise<Record<string, string | undefined>> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ac.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, string | undefined>;
  } finally {
    clearTimeout(timer);
  }
}

/** Zero/absent contract address → that module is "not deployed here". */
function isZeroAddr(a?: string): boolean {
  return !a || a.length !== 42 || /^0x0+$/i.test(a);
}

export async function run(ctx: CommandContext): Promise<void> {
  const { env, json } = ctx;
  const checks: Check[] = [];
  const skip = (name: string, why: string): void => {
    checks.push({ name, status: 'skip', detail: `skipped (${why})` });
  };

  // 1 — attestor reachable
  let cfg: Record<string, string | undefined> | null = null;
  if (!env.attestorUrl) {
    checks.push({
      name: 'attestor', status: 'fail', code: 'MISSING_ATTESTOR_URL',
      detail: 'no attestor URL is set',
      remedy: attestorUrlRemedy(),
    });
  } else {
    try {
      cfg = await fetchJson(`${env.attestorUrl}/config`);
      // A saved earlier name was moved at startup; one set in the env stays.
      const current = renamedAttestor(env.attestorUrl);
      checks.push({
        name: 'attestor', status: 'pass',
        detail: current ? `${env.attestorUrl} (now ${current}; the earlier name still answers — update AGENTIC_ATTESTOR_URL)` : env.attestorUrl,
      });
    } catch (e) {
      // As every other command says it: a garbage address is not "did not answer".
      const why = attestorUnreachable(env, e);
      checks.push({ name: 'attestor', status: 'fail', code: 'ATTESTOR_UNREACHABLE', detail: why.message, remedy: why.remedy });
    }
  }

  // 2 — RPC connectivity (explicit-wins: env override > attestor /config > SDK
  // default). Without an override the chain is the attestor's: with no
  // attestor to name it, there is no chain to probe (never a default one the
  // owner did not pick).
  const rpcUrl = env.rpcUrl ?? (cfg ? cfg.chain_rpc ?? RPC_URL : undefined);
  const publicClient: PublicClient | null = rpcUrl ? createPublicClient({ transport: http(rpcUrl) }) : null;
  let rpcOk = false;
  if (!publicClient) {
    skip('rpc', "needs the attestor's /config, or AGENTIC_RPC_URL");
  } else {
    try {
      const chainId = await publicClient.getChainId();
      rpcOk = true;
      checks.push({ name: 'rpc', status: 'pass', detail: `${rpcUrl} (chainId ${chainId})` });
    } catch (e) {
      const p = explainError(e);
      checks.push({
        name: 'rpc', status: 'fail', code: 'RPC_UNREACHABLE',
        detail: p.code === 'RPC_UNREACHABLE' ? p.message : `${rpcUrl}: ${p.message}`,
        remedy: 'set AGENTIC_RPC_URL to a reachable 0G RPC (an attestor /config may advertise an internal-only one)',
      });
    }
  }

  // 3 — wallet configured. Absent = skip (matching gas/ack/sandboxBalance,
  // which also skip without it — feedback.md F21); malformed stays a fail.
  let owner: `0x${string}` | undefined;
  if (!env.privateKey) {
    checks.push({
      name: 'wallet', status: 'skip', code: 'WALLET_REQUIRED',
      detail: 'no owner key configured (owner checks skipped)',
      remedy: currentSurface() === 'shell'
        ? `${shellStep('login')} saves it`
        : `${shellStep('login')}, or export AGENTIC_PRIVATE_KEY=0x…   # env only — no flag, by design`,
    });
  } else if (!/^0x[0-9a-fA-F]{64}$/.test(env.privateKey)) {
    checks.push({
      name: 'wallet', status: 'fail', code: 'WALLET_REQUIRED',
      detail: `${env.privateKeySource === 'file' ? 'the owner key saved by login' : 'AGENTIC_PRIVATE_KEY'} is malformed (expected 64 hex chars, 0x prefix optional)`,
      remedy: env.privateKeySource === 'file' ? shellTo('login', 'enter the key again') : 'export AGENTIC_PRIVATE_KEY=0x<64 hex chars>',
    });
  } else {
    owner = privateKeyToAccount(env.privateKey).address;
    checks.push({ name: 'wallet', status: 'pass', detail: `${owner} (${env.privateKeySource === 'file' ? 'saved by login' : 'from AGENTIC_PRIVATE_KEY'})` });
  }

  // 4 — gas: the owner must be able to pay for ack/deposit txs at all
  if (!owner) skip('gas', 'needs wallet');
  else if (!rpcOk || !publicClient) skip('gas', 'needs rpc');
  else {
    try {
      const bal = await publicClient.getBalance({ address: owner });
      if (bal > 0n) {
        checks.push({ name: 'gas', status: 'pass', detail: ogShown(bal) });
      } else {
        checks.push({
          name: 'gas', status: 'fail', code: 'PREFLIGHT_GAS',
          detail: '0 OG — the owner wallet cannot pay for ack/deposit transactions',
          remedy: `fund ${owner} with testnet OG (0G faucet), then retry`,
        });
      }
    } catch (e) {
      checks.push({
        name: 'gas', status: 'fail', code: 'PREFLIGHT_GAS',
        detail: `could not read balance: ${explainError(e).message}`,
        remedy: 'check RPC connectivity, then retry',
      });
    }
  }

  // 5 + 6 need the attestor config, the owner address, and an SDK client.
  if (!cfg) {
    skip('ack', 'needs attestor /config');
    skip('sandboxBalance', 'needs attestor /config');
  } else if (!owner) {
    skip('ack', 'needs wallet');
    skip('sandboxBalance', 'needs wallet');
  } else {
    let ag: AgenticID | null = null;
    let agErr = '';
    try {
      ag = await buildClient(env);
    } catch (e) {
      agErr = (e as Error).message;
    }

    const brokered = !!cfg.sandbox_broker;
    const depositIds = ag ? await ag.depositAckAppIds().catch(() => null) : null;
    const nowSec = Math.floor(Date.now() / 1000);
    let accountOk = false;
    if (brokered && ag) {
      let grantStatus: Awaited<ReturnType<AgenticID['sandboxGrant']['status']>> | null = null;
      let why = '';
      try {
        grantStatus = await ag.sandboxGrant.status(owner, { payFrom: '0g-account' });
      } catch (e) {
        why = `the 0G account grant could not be read: ${explainError(e).message}`;
      }
      if (grantStatus) {
        if (grantCoversAction(grantStatus, 'create', nowSec)) {
          if (depositIds === null) {
            try {
              if (!(await ag.ackStatus(owner, { payFrom: '0g-account' })).allAcked) why = 'the roots the 0G account needs are not acknowledged: run `ack`';
            } catch (e) {
              why = `the roots the 0G account needs could not be read: ${explainError(e).message}`;
            }
          }
          if (!why) {
            accountOk = true;
            const g = grantStatus.grant!;
            checks.push({
              name: '0gAccount', status: 'pass',
              detail: `grant covers ${g.actions?.join(', ')} until ${new Date((g.valid_until ?? 0) * 1000).toLocaleString()}${depositIds === null ? '; account roots acknowledged' : ''} (the money on the 0G account is not looked at here)`,
            });
          }
        } else {
          why = "this wallet lets AgentDNA pay nothing from its 0G account right now: `account allow <days>` allows it (1 to 366 days)";
        }
      }
      if (!accountOk) skip('0gAccount', why || 'the 0G account could not be checked');
    } else if (brokered) {
      skip('0gAccount', `needs the client (${agErr})`);
    }

    // 5 — trust-root ack
    if (isZeroAddr(cfg.tapp_registry_addr)) skip('ack', 'TappRegistry not deployed in this environment');
    else if (!ag) checks.push({ name: 'ack', status: 'fail', code: 'PREFLIGHT_ACK', detail: agErr, remedy: 'verify the attestor environment, then retry' });
    else {
      try {
        const [required, { allAcked, missing }] = await Promise.all([
          ag.requiredApps(),
          ag.ackStatus(owner),
        ]);
        if (allAcked) {
          checks.push({
            name: 'ack', status: 'pass',
            detail: depositIds === null
              ? 'all trust-root components acknowledged'
              : required.length === 0 ? 'nothing to acknowledge' : "the sandbox provider's version is acknowledged",
          });
        } else if (accountOk) skip('ack', `only for the sandbox deposit: not acknowledged: ${missing.join(', ')}`);
        else {
          checks.push({
            name: 'ack', status: 'fail', code: 'PREFLIGHT_ACK',
            detail: `not acknowledged: ${missing.join(', ')}`,
            remedy: shellStep('ack'),
          });
        }
      } catch (e) {
        if (accountOk) {
          skip('ack', `only for the sandbox deposit: could not read ack status: ${explainError(e).message}`);
        } else {
          checks.push({
            name: 'ack', status: 'fail', code: 'PREFLIGHT_ACK',
            detail: `could not read ack status: ${explainError(e).message}`,
            remedy: 'verify the attestor environment, then retry',
          });
        }
      }
    }

    // 6 — prepaid sandbox balance ≥ 0.1 OG
    if (isZeroAddr(cfg.sandbox_serving_addr)) skip('sandboxBalance', 'SandboxServing not deployed in this environment');
    else if (!ag) checks.push({ name: 'sandboxBalance', status: 'fail', code: 'PREFLIGHT_BALANCE', detail: agErr, remedy: 'verify the attestor environment, then retry' });
    else {
      try {
        const bal = await ag.getBalance({ user: owner });
        if (bal >= MIN_SANDBOX_BALANCE_WEI) {
          checks.push({ name: 'sandboxBalance', status: 'pass', detail: `${ogShown(bal)} (≥ 0.1 floor)` });
        } else if (accountOk) {
          skip('sandboxBalance', `only for the sandbox deposit: ${ogShown(bal)} — below the 0.1 OG deploy floor`);
        } else {
          checks.push({
            name: 'sandboxBalance', status: 'fail', code: 'PREFLIGHT_BALANCE',
            detail: `${ogShown(bal)} — below the 0.1 OG deploy floor`,
            remedy: shellStep(`deposit ${formatEther(MIN_SANDBOX_BALANCE_WEI - bal)}`),
          });
        }
      } catch (e) {
        if (accountOk) {
          skip('sandboxBalance', `only for the sandbox deposit: could not read sandbox balance: ${explainError(e).message}`);
        } else {
          checks.push({
            name: 'sandboxBalance', status: 'fail', code: 'PREFLIGHT_BALANCE',
            detail: `could not read sandbox balance: ${explainError(e).message}`,
            remedy: 'verify the attestor environment, then retry',
          });
        }
      }
    }
  }

  // — render + aggregate —
  const failed = checks.filter((c) => c.status === 'fail');
  const summary = {
    checks,
    passed: checks.filter((c) => c.status === 'pass').length,
    failed: failed.length,
    skipped: checks.filter((c) => c.status === 'skip').length,
  };

  if (!json) {
    const SYMBOL: Record<Status, string> = { pass: '✓', fail: '✗', skip: '⊘' };
    for (const c of checks) {
      print(`${SYMBOL[c.status]} ${c.name.padEnd(15)} ${c.detail}`);
      if (c.status === 'fail' && c.remedy) print(`${''.padEnd(2)}fix: ${c.remedy}`);
    }
    print('');
    print(`${summary.passed} passed, ${summary.failed} failed, ${summary.skipped} skipped`);
  }

  if (failed.length === 0) {
    if (json) emitOk(summary);
    return;
  }
  const first = failed[0];
  throw new CliError(first.code ?? 'UNKNOWN', `${failed.length} of ${checks.length} checks failed`, {
    remedy: first.remedy,
    details: summary,
  });
}
