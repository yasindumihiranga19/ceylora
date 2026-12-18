import { envSchema } from './env.schema.js';

describe('envSchema', () => {
  it('applies safe defaults', () => {
    expect(envSchema.parse({})).toEqual({
      NODE_ENV: 'development',
      PORT: 3000,
      CORS_ORIGINS: [],
    });
  });

  it('parses a comma-separated origin list', () => {
    const env = envSchema.parse({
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
    expect(envSchema.safeParse(input).success).toBe(false);
  });
});
