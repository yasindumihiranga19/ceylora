import { z } from 'zod';
import { SECURE_TOKEN_PATTERN } from '../secure-token.js';
import { newPasswordField, requiredString } from './fields.js';

export const verifyEmailSchema = z.strictObject({
  // Malformed tokens are rejected before any database lookup.
  token: requiredString('Token').regex(SECURE_TOKEN_PATTERN, {
    error: 'Token is not a valid verification token',
  }),
  // The account's password, chosen by whoever received the link.
  password: newPasswordField(),
});

export type VerifyEmailDto = z.infer<typeof verifyEmailSchema>;
