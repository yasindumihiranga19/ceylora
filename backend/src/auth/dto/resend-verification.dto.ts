import { z } from 'zod';
import { emailField } from './fields.js';

export const resendVerificationSchema = z.strictObject({
  email: emailField(),
});

export type ResendVerificationDto = z.infer<typeof resendVerificationSchema>;
