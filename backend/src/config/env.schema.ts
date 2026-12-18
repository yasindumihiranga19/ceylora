import { z } from 'zod';

/** An origin is scheme + host + optional port: no path, no trailing slash. */
const isHttpOrigin = (value: string): boolean => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && url.origin === value;
};

export const envSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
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
