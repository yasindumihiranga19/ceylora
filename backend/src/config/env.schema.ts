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

export const envSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  // Required: the app cannot run without its database.
  DATABASE_URL: z.string().refine(isPostgresUrl, {
    error: 'must be a postgresql:// connection URL',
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
});

export type Env = z.infer<typeof envSchema>;
