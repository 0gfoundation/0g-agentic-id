/** The 0G account behind a wallet, as the sandbox broker sees it. Amounts are
 *  whole millionths of a US dollar. */
export interface SandboxAccount {
  accountId: string;
  /** The access key of the account that this wallet is. Null when the account's own user signs in with the wallet. */
  keyId: string | null;
  /** Whether the broker orders sandboxes for this wallet now; `reason` says why not. */
  serve: boolean;
  reason: string;
  /** Another account pays for this one. */
  sponsored: boolean;
  /** What is in the account. Null for a wallet that may not see it, and when the broker does not say. */
  balanceMicros: number | null;
  /** What sandboxes may still cost before something stops them. Null when nothing limits them, or this wallet may not see it. */
  leftMicros: number | null;
  /** When a limit that is used up begins anew, in Unix seconds. */
  resetsAt: number | null;
  /** What the sandboxes that run now cost an hour. */
  runningHourlyMicros: number;
  spentTodayMicros: number;
  spentMonthMicros: number;
}

export const SANDBOX_ACCOUNT_QUESTION = 'GET:/v1/account';

const signedWhole = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) ? v : null);
const whole = (v: unknown): number => Math.max(0, signedWhole(v) ?? 0);

/** The broker's answer to a wallet that asked about its account: null when no
 *  0G account stands behind the wallet, undefined when it answered neither. */
export function sandboxAccountOf(status: number, text: string): SandboxAccount | null | undefined {
  let row: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    row = parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
  if (status === 403 && row.error === 'unknown_key') return null;
  if (status !== 200 || typeof row.serve !== 'boolean' || typeof row.account_id !== 'string') return undefined;
  const spent = (row.spent ?? {}) as { today_micros?: unknown; month_micros?: unknown };
  return {
    accountId: row.account_id,
    keyId: typeof row.key_id === 'string' && row.key_id ? row.key_id : null,
    serve: row.serve,
    reason: typeof row.reason === 'string' ? row.reason : '',
    sponsored: row.sponsored === true,
    balanceMicros: signedWhole(row.balance_micros),
    leftMicros: signedWhole(row.left_micros),
    resetsAt: signedWhole(row.resets_at) || null,
    runningHourlyMicros: whole(row.running_hourly_micros),
    spentTodayMicros: whole(spent.today_micros),
    spentMonthMicros: whole(spent.month_micros),
  };
}
