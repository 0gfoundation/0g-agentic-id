import type { SandboxPayFrom } from './context';

export class SandboxSellerError extends Error {
  readonly code: 'wrong_seller' | 'not_the_payer' | 'sandbox_broker_unavailable';
  constructor(code: SandboxSellerError['code'], message: string) {
    super(message);
    this.name = 'SandboxSellerError';
    this.code = code;
  }
}

export function wayOfDepositOrAccount(way: unknown): import('./context').SandboxPayFrom | null {
  if (way === 'account' || way === '0g-account') return '0g-account';
  if (way === 'deposit') return 'deposit';
  return null;
}
