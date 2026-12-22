import { envSchema } from './env.schema.js';

const DATABASE_URL = 'postgresql://user:pass@localhost:5432/ceylora_test';

describe('envSchema', () => {
  it('applies safe defaults', () => {
    expect(envSchema.parse({ DATABASE_URL })).toEqual({
      NODE_ENV: 'development',
      PORT: 3000,
      DATABASE_URL,
      CORS_ORIGINS: [],
    });
  });

  it('parses a comma-separated origin list', () => {
    const env = envSchema.parse({
      DATABASE_URL,
      CORS_ORIGINS: 'http://localhost:5173, https://ceylora.example',
    });

    expect(env.CORS_ORIGINS).toEqual([
      'http://localhost:5173',
      'https://ceylora.example',
    ]);
  });

  it.each([
    { PORT: 'abc' },
    { PORT: '70000' },
    { NODE_ENV: 'staging' },
    { CORS_ORIGINS: '*' },
    { CORS_ORIGINS: 'http://localhost:5173/' },
    { CORS_ORIGINS: 'ftp://ceylora.example' },
  ])('rejects %o', (input) => {
    expect(envSchema.safeParse({ DATABASE_URL, ...input }).success).toBe(false);
  });

  it.each([
    {},
    { DATABASE_URL: '' },
    { DATABASE_URL: 'not a url' },
    { DATABASE_URL: 'mysql://user:pass@localhost:3306/ceylora' },
  ])('rejects a missing or non-PostgreSQL DATABASE_URL: %o', (input) => {
    expect(envSchema.safeParse(input).success).toBe(false);
  });
});
