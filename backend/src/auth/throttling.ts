import type { ThrottlerModuleOptions } from '@nestjs/throttler';
import { isIPv6 } from 'node:net';

const MINUTE_MS = 60_000;

/**
 * Who a limit counts against. One IPv6 customer usually controls a whole /64,
 * so counting single addresses would let them start afresh at will.
 */
export function clientKey(ip: string): string {
  const mapped = /^::ffff:([\d.]+)$/i.exec(ip);
  if (mapped) return mapped[1];
  const address = ip.split('%')[0];
  if (!isIPv6(address)) return ip;

  // URL writes every IPv6 address in one canonical, compressed form.
  const canonical = new URL(`http://[${address}]`).hostname.slice(1, -1);
  const [head, tail] = canonical
    .split('::')
    .map((part) => (part ? part.split(':') : []));
  const zeros = tail ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array<string>(zeros).fill('0'), ...(tail ?? [])];
  return `${groups.slice(0, 4).join(':')}::/64`;
}

/**
 * Per-IP limits, applied only where ThrottlerGuard is used. Storage is in
 * memory, so limits are per process; a shared store is needed once the API
 * runs on several instances.
 */
export const throttlerOptions: ThrottlerModuleOptions = {
  throttlers: [{ name: 'default', ttl: MINUTE_MS, limit: 10 }],
  getTracker: (req) => clientKey(String(req.ip)),
};

/** Password guessing is the main threat. PasswordAttempts also limits it per account. */
export const LOGIN_THROTTLE = { default: { ttl: MINUTE_MS, limit: 5 } };
/** Each request costs a password hash, and a success sends an email. */
export const REGISTER_THROTTLE = { default: { ttl: MINUTE_MS, limit: 5 } };
export const VERIFY_EMAIL_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 10 },
};
/** Legitimate clients refresh about every 15 minutes. */
export const REFRESH_THROTTLE = { default: { ttl: MINUTE_MS, limit: 20 } };
/** On top of the 60-second per-user cooldown, limits probing many emails. */
export const RESEND_VERIFICATION_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 3 },
};
/** On top of the per-account limits, limits probing many emails. */
export const FORGOT_PASSWORD_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 3 },
};
/** Tokens are 256-bit; this limits password hashing. */
export const RESET_PASSWORD_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 5 },
};
/** As strict as login: a stolen session could guess the password here. */
export const CHANGE_PASSWORD_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 5 },
};
export const PROFILE_READ_THROTTLE = { default: { ttl: MINUTE_MS, limit: 60 } };
export const PROFILE_WRITE_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 20 },
};
/** Per IP; wrong codes are also limited per account (MAX_FAILED_ATTEMPTS). */
export const MFA_THROTTLE = { default: { ttl: MINUTE_MS, limit: 10 } };
/** On top of the per-account limits, limits probing many emails. */
export const SIGN_IN_LINK_THROTTLE = { default: { ttl: MINUTE_MS, limit: 3 } };
export const USE_SIGN_IN_LINK_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 10 },
};
/** Each request sends an email. */
export const INVITATION_EMAIL_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 5 },
};
/** The public invitation steps. Tokens are 256-bit; this limits password hashing. */
export const INVITATION_ACCEPT_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 10 },
};
export const ADMIN_READ_THROTTLE = { default: { ttl: MINUTE_MS, limit: 60 } };
export const ADMIN_WRITE_THROTTLE = { default: { ttl: MINUTE_MS, limit: 20 } };
