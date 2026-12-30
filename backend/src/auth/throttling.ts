import type { ThrottlerModuleOptions } from '@nestjs/throttler';

const MINUTE_MS = 60_000;

/**
 * Per-IP limits, applied only where ThrottlerGuard is used. Storage is in
 * memory, so limits are per process; a shared store is needed once the API
 * runs on several instances.
 */
export const throttlerOptions: ThrottlerModuleOptions = [
  { name: 'default', ttl: MINUTE_MS, limit: 10 },
];

/** Password guessing is the main threat: 5 attempts per minute. */
export const LOGIN_THROTTLE = { default: { ttl: MINUTE_MS, limit: 5 } };
/** Legitimate clients refresh about every 15 minutes. */
export const REFRESH_THROTTLE = { default: { ttl: MINUTE_MS, limit: 20 } };
/** On top of the 60-second per-user cooldown, limits probing many emails. */
export const RESEND_VERIFICATION_THROTTLE = {
  default: { ttl: MINUTE_MS, limit: 3 },
};
/** Per IP; wrong codes are also limited per account (MAX_FAILED_ATTEMPTS). */
export const MFA_THROTTLE = { default: { ttl: MINUTE_MS, limit: 10 } };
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
