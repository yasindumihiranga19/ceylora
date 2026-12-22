import { z } from 'zod';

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
const isVerificationPageUrl = (value: string): boolean => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && url.hash === '';
};

export const envSchema = z
  .object({
    NODE_ENV: z
      .enum(['development', 'test', 'production'])
      .default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    // Required: the app cannot run without its database.
    DATABASE_URL: z.string().refine(isPostgresUrl, {
      error: 'must be a postgresql:// connection URL',
    }),
    // Frontend page that completes verification, e.g. http://localhost:5173/verify-email
    EMAIL_VERIFICATION_URL: z.string().refine(isVerificationPageUrl, {
      error: 'must be an http(s) URL without a #fragment',
    }),
    // Comma-separated allowlist. Empty means no cross-origin access.
    CORS_ORIGINS: z
      .string()
      .default('')
      .transform((value) =>
        value
          .split(',')
          .map((origin) => origin.trim())
          .filter(Boolean),
      )
      .pipe(
        z.array(
          z.string().refine(isHttpOrigin, {
            error: 'must be an origin such as http://localhost:5173',
          }),
        ),
      ),
  })
  .superRefine((env, ctx) => {
    // Verification links carry a secret, so production must use HTTPS.
    if (
      env.NODE_ENV === 'production' &&
      URL.canParse(env.EMAIL_VERIFICATION_URL) &&
      new URL(env.EMAIL_VERIFICATION_URL).protocol !== 'https:'
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['EMAIL_VERIFICATION_URL'],
        message: 'must use https:// in production',
      });
    }
  });

export type Env = z.infer<typeof envSchema>;
