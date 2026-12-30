import { generateSecureToken } from '../auth/secure-token.js';
import { mfaCodeSchema, mfaRecoverSchema } from './dto/mfa.dto.js';
import {
  generateRecoveryCodes,
  normalizeRecoveryCode,
  RECOVERY_CODE_PATTERN,
} from './recovery-codes.js';

const challengeToken = generateSecureToken();

describe('recovery codes', () => {
  it('generates ten distinct, readable codes', () => {
    const codes = generateRecoveryCodes();

    expect(new Set(codes).size).toBe(10);
    for (const code of codes) {
      expect(code).toMatch(/^([A-Z2-7]{4}-){3}[A-Z2-7]{4}$/);
      expect(normalizeRecoveryCode(code)).toMatch(RECOVERY_CODE_PATTERN);
    }
  });

  it('accepts a code however it is typed', () => {
    for (const recoveryCode of [
      'ABCD-EFGH-JKLM-NPQR',
      'abcdefghjklmnpqr',
      ' abcd efgh jklm npqr ',
    ]) {
      expect(
        mfaRecoverSchema.parse({ challengeToken, recoveryCode }).recoveryCode,
      ).toBe('ABCDEFGHJKLMNPQR');
    }
  });

  it.each(['', 'ABCD', 'ABCD-EFGH-JKLM-NPQ1', 'A'.repeat(17), 42, undefined])(
    'rejects %j',
    (recoveryCode) => {
      expect(
        mfaRecoverSchema.safeParse({ challengeToken, recoveryCode }).success,
      ).toBe(false);
    },
  );
});

describe('mfaCodeSchema', () => {
  it('accepts a code with the space apps display', () => {
    expect(mfaCodeSchema.parse({ challengeToken, code: '012 345' }).code).toBe(
      '012345',
    );
  });

  it.each([
    '12345',
    '1234567',
    'abcdef',
    '１２３４５６',
    '',
    123456,
    undefined,
  ])('rejects %j', (code) => {
    expect(mfaCodeSchema.safeParse({ challengeToken, code }).success).toBe(
      false,
    );
  });

  it('rejects malformed challenge tokens and unknown fields', () => {
    const code = '123456';
    expect(
      mfaCodeSchema.safeParse({ challengeToken: 'short', code }).success,
    ).toBe(false);
    expect(
      mfaCodeSchema.safeParse({ challengeToken, code, role: 'x' }).success,
    ).toBe(false);
  });
});
