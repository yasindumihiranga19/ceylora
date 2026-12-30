import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

// RFC 6238 with the parameters every authenticator app supports. Google
// Authenticator ignores other algorithms, digits or periods, so do not change.
const STEP_SECONDS = 30;
const DIGITS = 6;
/** 160 bits, as RFC 4226 recommends for HMAC-SHA1. */
export const TOTP_SECRET_BYTES = 20;
/** Accept one step either side: about 30 seconds of clock drift. */
const DRIFT_STEPS = 1;
const ISSUER = 'CEYLORA';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32 without padding, as authenticator apps expect. */
export function encodeBase32(bytes: Buffer): string {
  let output = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  return bits > 0
    ? output + BASE32_ALPHABET[(value << (5 - bits)) & 31]
    : output;
}

export const generateTotpSecret = (): Buffer => randomBytes(TOTP_SECRET_BYTES);

/** The number of the 30-second step a moment falls in. */
export const totpStepAt = (moment: Date): number =>
  Math.floor(moment.getTime() / 1000 / STEP_SECONDS);

/** The code for one step (RFC 4226 HOTP with the step as counter). */
export function totpCode(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const number = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** DIGITS).padStart(DIGITS, '0');
}

/**
 * The step a six-digit code belongs to, or null if it is wrong or outside the
 * drift window. The caller must reject steps that were already used.
 */
export function matchTotpStep(
  secret: Buffer,
  code: string,
  now: Date,
): number | null {
  const given = Buffer.from(code);
  const current = totpStepAt(now);
  let matched: number | null = null;
  // Always checks the whole window, so timing does not reveal the step.
  for (
    let step = current - DRIFT_STEPS;
    step <= current + DRIFT_STEPS;
    step++
  ) {
    const expected = Buffer.from(totpCode(secret, step));
    if (given.length === expected.length && timingSafeEqual(given, expected)) {
      matched = step;
    }
  }
  return matched;
}

/** The URI behind the QR code. Contains the secret: never log it. */
export function buildOtpauthUri(secret: Buffer, accountName: string): string {
  const label = `${ISSUER}:${encodeURIComponent(accountName)}`;
  const params = new URLSearchParams({
    secret: encodeBase32(secret),
    issuer: ISSUER,
    algorithm: 'SHA1',
    digits: String(DIGITS),
    period: String(STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
