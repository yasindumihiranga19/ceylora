import { isIP } from 'node:net';
import { z } from 'zod';
import {
  allMfaKeys,
  hasDuplicates,
  isAes256Key,
  parseMfaKey,
} from './mfa-keys.js';

/** An origin is scheme + host + optional port: no path, no trailing slash. */
const isHttpOrigin = (value: string): boolean => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && url.origin === value;
};

const isPostgresUrl = (value: string): boolean =>
  URL.canParse(value) &&
  ['postgres:', 'postgresql:'].includes(new URL(value).protocol);

/** An http(s) page URL with no fragment: the token is appended as #token=. */
const isTokenPageUrl = (value: string): boolean => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && url.hash === '';
};

/** An IP address or CIDR range. Very wide ranges would trust strangers. */
const isProxyAddress = (value: string): boolean => {
  const [address, prefix, ...rest] = value.split('/');
  const version = isIP(address);
  if (!version || rest.length > 0) return false;
  if (prefix === undefined) return true;
  return (
    /^\d{1,3}$/.test(prefix) &&
    Number(prefix) >= 8 &&
    Number(prefix) <= (version === 4 ? 32 : 128)
  );
};

/** A comma-separated variable; empty means none. */
const commaSeparated = (isValid: (item: string) => boolean, error: string) =>
  z
    .string()
    .default('')
    .transform((value) =>
      value
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean),
    )
    .pipe(z.array(z.string().refine(isValid, { error })));

export const envSchema = z
  .object({
    // Required: development mode logs email links, so it must never be what a
    // server falls back to because a variable was forgotten.
    NODE_ENV: z.enum(['development', 'test', 'production'], {
      error: 'must be set to development, test or production',
    }),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    // Required: the app cannot run without its database.
    DATABASE_URL: z.string().refine(isPostgresUrl, {
      error: 'must be a postgresql:// connection URL',
    }),
    // Frontend page that completes verification, e.g. http://localhost:5173/verify-email
    EMAIL_VERIFICATION_URL: z.string().refine(isTokenPageUrl, {
      error: 'must be an http(s) URL without a #fragment',
    }),
    // Frontend page where an invited admin sets up their account. The default
    // is for local development only: production refuses it (not https).
    ADMIN_INVITATION_URL: z
      .string()
      .default('http://localhost:5173/admin/accept-invitation')
      .refine(isTokenPageUrl, {
        error: 'must be an http(s) URL without a #fragment',
      }),
    // Frontend page that lets an admin's new browser sign in. Same rules.
    ADMIN_SIGN_IN_LINK_URL: z
      .string()
      .default('http://localhost:5173/admin/sign-in-link')
      .refine(isTokenPageUrl, {
        error: 'must be an http(s) URL without a #fragment',
      }),
    // Frontend page where a customer chooses a new password. Same rules.
    PASSWORD_RESET_URL: z
      .string()
      .default('http://localhost:5173/reset-password')
      .refine(isTokenPageUrl, {
        error: 'must be an http(s) URL without a #fragment',
      }),
    // HS256 signing key for access tokens. Generate with:
    // node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
    JWT_ACCESS_SECRET: z
      .string({ error: 'is required' })
      .min(32, { error: 'must be at least 32 characters' }),
    // Encrypts admin TOTP secrets at rest. Losing or changing it makes every
    // enrolled authenticator unusable. Generate with:
    // node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
    // This is key version 1. Required while version 1 is active.
    MFA_ENCRYPTION_KEY: z
      .string()
      .refine(isAes256Key, { error: 'must be 32 random bytes in base64' })
      .optional(),
    // Later versions, for rotation: 2:<key>,3:<key> (docs/mfa-key-rotation.md).
    MFA_ENCRYPTION_KEYS: commaSeparated(
      (value) => parseMfaKey(value) !== null,
      'must list <version>:<32 random bytes in base64>, from version 2',
    ),
    // The version that encrypts. Every configured version decrypts.
    MFA_ENCRYPTION_ACTIVE_VERSION: z.coerce
      .number()
      .int()
      .min(1)
      .max(999)
      .default(1),
    // Short-lived by design: 15 minutes unless overridden (1 minute to 1 hour).
    JWT_ACCESS_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(3600)
      .default(900),
    // Fixed from login; rotation never extends it (1 to 90 days).
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(7),
    // Comma-separated allowlist. Empty means no cross-origin access.
    CORS_ORIGINS: commaSeparated(
      isHttpOrigin,
      'must be an origin such as http://localhost:5173',
    ),
    // Reverse proxies whose X-Forwarded-For is believed. Empty means none, so
    // clients cannot choose the IP that rate limits and audit records use.
    TRUST_PROXY: commaSeparated(
      isProxyAddress,
      'must be an IP address or a CIDR range such as 10.0.0.0/8',
    ),
  })
  .superRefine((env, ctx) => {
    const keys = allMfaKeys(env.MFA_ENCRYPTION_KEY, env.MFA_ENCRYPTION_KEYS);
    const active = env.MFA_ENCRYPTION_ACTIVE_VERSION;
    if (!keys.some(({ version }) => version === active)) {
      ctx.addIssue({
        code: 'custom',
        path: [active === 1 ? 'MFA_ENCRYPTION_KEY' : 'MFA_ENCRYPTION_KEYS'],
        message: `is required for the active key version ${active}`,
      });
    }
    if (hasDuplicates(keys)) {
      ctx.addIssue({
        code: 'custom',
        path: ['MFA_ENCRYPTION_KEYS'],
        message: 'must not repeat a version or a key',
      });
    }
    // These links carry a secret, so production must use HTTPS.
    for (const field of [
      'EMAIL_VERIFICATION_URL',
      'ADMIN_INVITATION_URL',
      'ADMIN_SIGN_IN_LINK_URL',
      'PASSWORD_RESET_URL',
    ] as const) {
      if (
        env.NODE_ENV === 'production' &&
        URL.canParse(env[field]) &&
        new URL(env[field]).protocol !== 'https:'
      ) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: 'must use https:// in production',
        });
      }
    }
    // These origins receive tokens, which plain HTTP would expose.
    if (
      env.NODE_ENV === 'production' &&
      env.CORS_ORIGINS.some((origin) => !origin.startsWith('https:'))
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['CORS_ORIGINS'],
        message: 'must use https:// in production',
      });
    }
  });

export type Env = z.infer<typeof envSchema>;
