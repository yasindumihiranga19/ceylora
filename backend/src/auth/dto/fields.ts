import { z } from 'zod';

// Upper bound guards against hashing very long inputs (a cheap DoS vector).
export const PASSWORD_MAX = 128;

/** Distinguishes a missing field from one of the wrong type. */
export const requiredString = (label: string) =>
  z.string({
    error: (issue) =>
      issue.input === undefined
        ? `${label} is required`
        : `${label} must be a string`,
  });

/**
 * Names and similar text. PostgreSQL cannot store a NUL, and a line break
 * could forge an email header. Joiners used by Sinhala and Tamil are allowed.
 */
const singleLine = (label: string) =>
  requiredString(label)
    .trim()
    .regex(/^\P{Cc}*$/u, {
      error: `${label} must not contain control characters`,
    });

/** Optional text: trimmed, and an empty value counts as not provided. */
export const optionalText = (label: string, max: number) =>
  singleLine(label)
    .max(max, { error: `${label} must be at most ${max} characters` })
    .optional()
    .transform((value) => value || undefined);

/**
 * For updating optional text: left out means unchanged, while null or an
 * empty value removes it.
 */
export const clearableText = (label: string, max: number) =>
  singleLine(label)
    .max(max, { error: `${label} must be at most ${max} characters` })
    .nullable()
    .optional()
    .transform((value) => (value === '' ? null : value));

/**
 * Email: trimmed and lowercased before validation, matching the database
 * CHECK (email = lower(btrim(email))). Shared so every form normalizes alike.
 */
export const emailField = () =>
  requiredString('Email')
    .trim()
    .toLowerCase()
    .pipe(
      z
        .email({ error: 'Email must be a valid email address' })
        .max(255, { error: 'Email must be at most 255 characters' }),
    );

export const firstNameField = () =>
  singleLine('First name')
    .min(1, { error: 'First name is required' })
    .max(100, { error: 'First name must be at most 100 characters' });

export const lastNameField = () => optionalText('Last name', 100);

/** For choosing a password. Never trimmed: spaces are part of the password. */
export const newPasswordField = () =>
  requiredString('Password')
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
    });
