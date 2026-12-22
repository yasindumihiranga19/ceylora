import { z } from 'zod';
import { emailField, PASSWORD_MAX, requiredString } from './fields.js';

export const loginSchema = z.strictObject({
  email: emailField(),
  // Only presence and the length cap are checked: complexity rules belong to
  // registration, and repeating them here would hint at what is valid.
  password: requiredString('Password')
    .min(1, { error: 'Password is required' })
    .max(PASSWORD_MAX, {
      error: `Password must be at most ${PASSWORD_MAX} characters`,
    }),
});

export type LoginDto = z.infer<typeof loginSchema>;
