import { envSchema } from './env.schema.js';

const DATABASE_URL = 'postgresql://user:pass@localhost:5432/ceylora_test';
const EMAIL_VERIFICATION_URL = 'http://localhost:5173/verify-email';
const required = { DATABASE_URL, EMAIL_VERIFICATION_URL };

describe('envSchema', () => {
  it('applies safe defaults', () => {
    expect(envSchema.parse(required)).toEqual({
      NODE_ENV: 'development',
      PORT: 3000,
      DATABASE_URL,
      EMAIL_VERIFICATION_URL,
      CORS_ORIGINS: [],
    });
  });

  it('parses a comma-separated origin list', () => {
    const env = envSchema.parse({
      ...required,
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
    expect(envSchema.safeParse({ ...required, ...input }).success).toBe(false);
  });

  it.each([
    { EMAIL_VERIFICATION_URL },
    { EMAIL_VERIFICATION_URL, DATABASE_URL: '' },
    { EMAIL_VERIFICATION_URL, DATABASE_URL: 'not a url' },
    {
      EMAIL_VERIFICATION_URL,
      DATABASE_URL: 'mysql://user:pass@localhost:3306/ceylora',
    },
  ])('rejects a missing or non-PostgreSQL DATABASE_URL: %o', (input) => {
    expect(envSchema.safeParse(input).success).toBe(false);
  });

  describe('EMAIL_VERIFICATION_URL', () => {
    it('is required', () => {
      expect(envSchema.safeParse({ DATABASE_URL }).success).toBe(false);
    });

    it.each([
      '',
      'not a url',
      'ftp://ceylora.example/verify-email',
      'http://localhost:5173/verify-email#token=abc',
    ])('rejects %j', (value) => {
      expect(
        envSchema.safeParse({ DATABASE_URL, EMAIL_VERIFICATION_URL: value })
          .success,
      ).toBe(false);
    });

    it('requires https in production', () => {
      const result = envSchema.safeParse({
        ...required,
        NODE_ENV: 'production',
      });

      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toBe(
        'must use https:// in production',
      );
    });

    it('accepts https in production', () => {
      const result = envSchema.safeParse({
        DATABASE_URL,
        NODE_ENV: 'production',
        EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
      });

      expect(result.success).toBe(true);
    });
  });
});
