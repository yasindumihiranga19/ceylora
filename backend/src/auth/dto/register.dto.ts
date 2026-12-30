import { z } from 'zod';
import {
  emailField,
  firstNameField,
  lastNameField,
  newPasswordField,
  optionalText,
} from './fields.js';

// Strict: unknown fields (e.g. "role", "isEmailVerified") are rejected, not
// silently dropped, so clients cannot attempt mass assignment.
export const registerSchema = z.strictObject({
  firstName: firstNameField(),

  lastName: lastNameField(),

  email: emailField(),

  password: newPasswordField(),

  // Format rules (e.g. E.164) are deliberately not enforced yet.
  phoneNumber: optionalText('Phone number', 20),
});

export type RegisterDto = z.infer<typeof registerSchema>;
