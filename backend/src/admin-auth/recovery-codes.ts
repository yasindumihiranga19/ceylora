import { randomBytes } from 'node:crypto';
import { encodeBase32 } from './totp.js';

export const RECOVERY_CODE_COUNT = 10;
/** 80 random bits, which base32 encodes as exactly 16 characters. */
const CODE_BYTES = 10;

/** A normalized code: no separators, upper case. Its alphabet has no 0 or 1. */
export const RECOVERY_CODE_PATTERN = /^[A-Z2-7]{16}$/;

/** Fresh codes such as "ABCD-EFGH-JKLM-NPQR". Show once; store only hashes. */
export const generateRecoveryCodes = (): string[] =>
  Array.from({ length: RECOVERY_CODE_COUNT }, () =>
    groupByFour(encodeBase32(randomBytes(CODE_BYTES)), '-'),
  );

/** Undoes the formatting a person may add or drop when typing a code. */
export const normalizeRecoveryCode = (input: string): string =>
  input.replace(/[\s-]/g, '').toUpperCase();

export const groupByFour = (value: string, separator: string): string =>
  value.replace(/(.{4})(?=.)/g, `$1${separator}`);
