import { z } from 'zod';
import { SECURE_TOKEN_PATTERN } from '../secure-token.js';
import {
  emailField,
  newPasswordField,
  PASSWORD_MAX,
  requiredString,
} from './fields.js';

export const forgotPasswordSchema = z.strictObject({ email: emailField() });

export const resetPasswordSchema = z.strictObject({
  // Malformed tokens are rejected before any database lookup.
  token: requiredString('Token').regex(SECURE_TOKEN_PATTERN, {
    error: 'Token is not a valid password reset token',
  }),
  password: newPasswordField(),
});

export const changePasswordSchema = z
  .strictObject({
    // No complexity rules here, as in login: they would hint at what is valid.
    currentPassword: requiredString('Current password')
      .min(1, { error: 'Current password is required' })
      .max(PASSWORD_MAX, {
        error: `Current password must be at most ${PASSWORD_MAX} characters`,
      }),
    newPassword: newPasswordField(),
  })
  .refine((dto) => dto.newPassword !== dto.currentPassword, {
    path: ['newPassword'],
    error: 'New password must be different from the current password',
  });

export type ForgotPasswordDto = z.infer<typeof forgotPasswordSchema>;
export type ResetPasswordDto = z.infer<typeof resetPasswordSchema>;
export type ChangePasswordDto = z.infer<typeof changePasswordSchema>;
