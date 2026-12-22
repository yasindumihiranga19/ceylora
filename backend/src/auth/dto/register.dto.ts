import { z } from 'zod';

/** Distinguishes a missing field from one of the wrong type. */
const requiredString = (label: string) =>
  z.string({
    error: (issue) =>
      issue.input === undefined
        ? `${label} is required`
        : `${label} must be a string`,
  });

/** Optional text: trimmed, and an empty value counts as not provided. */
const optionalText = (label: string, max: number) =>
  requiredString(label)
    .trim()
    .max(max, { error: `${label} must be at most ${max} characters` })
    .optional()
    .transform((value) => value || undefined);

// Upper bound guards against hashing very long inputs (a cheap DoS vector).
const PASSWORD_MAX = 128;

// Strict: unknown fields (e.g. "role", "isEmailVerified") are rejected, not
// silently dropped, so clients cannot attempt mass assignment.
export const registerSchema = z.strictObject({
  firstName: requiredString('First name')
    .trim()
    .min(1, { error: 'First name is required' })
    .max(100, { error: 'First name must be at most 100 characters' }),

  lastName: optionalText('Last name', 100),

  // Trimmed and lowercased before validation, matching the database CHECK.
  email: requiredString('Email')
    .trim()
    .toLowerCase()
    .pipe(
      z
        .email({ error: 'Email must be a valid email address' })
        .max(255, { error: 'Email must be at most 255 characters' }),
    ),

  // Never trimmed: spaces are part of the password.
  password: requiredString('Password')
    .min(8, { error: 'Password must be at least 8 characters' })
    .max(PASSWORD_MAX, {
      error: `Password must be at most ${PASSWORD_MAX} characters`,
    })
    .regex(/\p{Lu}/u, {
      error: 'Password must contain at least one uppercase letter',
    })
    .regex(/\p{Ll}/u, {
      error: 'Password must contain at least one lowercase letter',
    })
    .regex(/\p{Nd}/u, { error: 'Password must contain at least one digit' })
    .regex(/[^\p{L}\p{N}\s]/u, {
      error: 'Password must contain at least one special character',
    }),

  // Format rules (e.g. E.164) are deliberately not enforced yet.
  phoneNumber: optionalText('Phone number', 20),
});

export type RegisterDto = z.infer<typeof registerSchema>;
