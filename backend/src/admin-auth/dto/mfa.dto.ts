import { z } from 'zod';
import { requiredString } from '../../auth/dto/fields.js';
import { SECURE_TOKEN_PATTERN } from '../../auth/secure-token.js';
import {
  normalizeRecoveryCode,
  RECOVERY_CODE_PATTERN,
} from '../recovery-codes.js';

// Malformed values are rejected before any database lookup.
const challengeToken = requiredString('Challenge token').regex(
  SECURE_TOKEN_PATTERN,
  { error: 'Challenge token is not valid' },
);

/** Authenticator apps display codes as "123 456". */
export const totpCodeField = requiredString('Code')
  .max(20, { error: 'Code must be 6 digits' })
  .transform((value) => value.replace(/\s/g, ''))
  .pipe(z.string().regex(/^[0-9]{6}$/, { error: 'Code must be 6 digits' }));

const recoveryCode = requiredString('Recovery code')
  .max(50, { error: 'Recovery code is not valid' })
  .transform(normalizeRecoveryCode)
  .pipe(
    z
      .string()
      .regex(RECOVERY_CODE_PATTERN, { error: 'Recovery code is not valid' }),
  );

export const mfaSetupSchema = z.strictObject({ challengeToken });
export const mfaCodeSchema = z.strictObject({
  challengeToken,
  code: totpCodeField,
});
export const mfaRecoverSchema = z.strictObject({
  challengeToken,
  recoveryCode,
});
export const regenerateCodesSchema = z.strictObject({ code: totpCodeField });

export type MfaSetupDto = z.infer<typeof mfaSetupSchema>;
export type MfaCodeDto = z.infer<typeof mfaCodeSchema>;
export type MfaRecoverDto = z.infer<typeof mfaRecoverSchema>;
export type RegenerateCodesDto = z.infer<typeof regenerateCodesSchema>;
