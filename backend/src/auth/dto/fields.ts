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

/** Optional text: trimmed, and an empty value counts as not provided. */
export const optionalText = (label: string, max: number) =>
  requiredString(label)
    .trim()
    .max(max, { error: `${label} must be at most ${max} characters` })
    .optional()
    .transform((value) => value || undefined);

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
