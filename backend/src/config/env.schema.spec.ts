import { envSchema } from './env.schema.js';

const DATABASE_URL = 'postgresql://user:pass@localhost:5432/ceylora_test';
const EMAIL_VERIFICATION_URL = 'http://localhost:5173/verify-email';
const JWT_ACCESS_SECRET = 'test-secret-that-is-at-least-32-characters';
const MFA_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
const required = {
  NODE_ENV: 'development',
  DATABASE_URL,
  EMAIL_VERIFICATION_URL,
  JWT_ACCESS_SECRET,
  MFA_ENCRYPTION_KEY,
};

/** Fields that failed validation, so each test checks the field it targets. */
const failingFields = (input: Record<string, unknown>): string[] => {
  const result = envSchema.safeParse(input);
  return result.success
    ? []
    : result.error.issues.map((issue) => String(issue.path[0]));
};

describe('envSchema', () => {
  it('applies safe defaults', () => {
    expect(envSchema.parse(required)).toEqual({
      NODE_ENV: 'development',
      PORT: 3000,
      DATABASE_URL,
      EMAIL_VERIFICATION_URL,
      ADMIN_INVITATION_URL: 'http://localhost:5173/admin/accept-invitation',
      ADMIN_SIGN_IN_LINK_URL: 'http://localhost:5173/admin/sign-in-link',
      PASSWORD_RESET_URL: 'http://localhost:5173/reset-password',
      JWT_ACCESS_SECRET,
      MFA_ENCRYPTION_KEY,
      MFA_ENCRYPTION_KEYS: [],
      MFA_ENCRYPTION_ACTIVE_VERSION: 1,
      JWT_ACCESS_TTL_SECONDS: 900,
      REFRESH_TOKEN_TTL_DAYS: 7,
      CORS_ORIGINS: [],
      TRUST_PROXY: [],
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
    ['PORT', 'abc'],
    ['PORT', '70000'],
    ['NODE_ENV', 'staging'],
    ['NODE_ENV', undefined],
    ['NODE_ENV', ''],
    ['TRUST_PROXY', 'true'],
    ['TRUST_PROXY', '1'],
    ['TRUST_PROXY', '0.0.0.0/0'],
    ['TRUST_PROXY', '::/0'],
    ['TRUST_PROXY', '10.0.0.0/33'],
    ['TRUST_PROXY', '10.0.0.0/8/8'],
    ['TRUST_PROXY', '10.0.0.1, proxy.internal'],
    ['CORS_ORIGINS', '*'],
    ['CORS_ORIGINS', 'http://localhost:5173/'],
    ['CORS_ORIGINS', 'ftp://ceylora.example'],
  ])('rejects %s=%j', (field, value) => {
    expect(failingFields({ ...required, [field]: value })).toContain(field);
  });

  it('parses the trusted proxies', () => {
    const TRUST_PROXY = '10.0.0.0/8, 127.0.0.1,fd00::/8';
    expect(envSchema.parse({ ...required, TRUST_PROXY }).TRUST_PROXY).toEqual([
      '10.0.0.0/8',
      '127.0.0.1',
      'fd00::/8',
    ]);
  });

  it('requires https origins in production', () => {
    const production = {
      ...required,
      NODE_ENV: 'production',
      EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
      ADMIN_INVITATION_URL: 'https://ceylora.example/join',
      ADMIN_SIGN_IN_LINK_URL: 'https://ceylora.example/link',
      PASSWORD_RESET_URL: 'https://ceylora.example/reset',
    };
    const failing = (CORS_ORIGINS: string) =>
      failingFields({ ...production, CORS_ORIGINS });

    expect(failing('https://ceylora.example')).toEqual([]);
    expect(failing('https://a.example,http://b.example')).toEqual([
      'CORS_ORIGINS',
    ]);
  });

  it.each([
    undefined,
    '',
    'not a url',
    'mysql://user:pass@localhost:3306/ceylora',
  ])('rejects a missing or non-PostgreSQL DATABASE_URL: %j', (value) => {
    expect(failingFields({ ...required, DATABASE_URL: value })).toContain(
      'DATABASE_URL',
    );
  });

  it.each([
    undefined,
    '',
    'too-short',
    Buffer.alloc(16).toString('base64'),
    Buffer.alloc(33).toString('base64'),
    '!'.repeat(43),
  ])('rejects a missing or malformed MFA_ENCRYPTION_KEY: %j', (value) => {
    expect(failingFields({ ...required, MFA_ENCRYPTION_KEY: value })).toEqual([
      'MFA_ENCRYPTION_KEY',
    ]);
  });

  describe('MFA key versions', () => {
    const key = (byte: number) => Buffer.alloc(32, byte).toString('base64');
    const failing = (overrides: object) =>
      failingFields({ ...required, ...overrides });

    it('accepts a second key, and later only that one', () => {
      const MFA_ENCRYPTION_KEYS = `2:${key(8)}, 3:${key(9)}`;
      expect(failing({ MFA_ENCRYPTION_KEYS })).toEqual([]);
      expect(
        failing({
          MFA_ENCRYPTION_KEY: undefined,
          MFA_ENCRYPTION_KEYS,
          MFA_ENCRYPTION_ACTIVE_VERSION: '3',
        }),
      ).toEqual([]);
    });

    it.each([
      ['no version', key(8)],
      ['version 1', `1:${key(8)}`],
      ['version 0', `0:${key(8)}`],
      ['a short key', '2:abc'],
      ['a repeated version', `2:${key(8)},2:${key(9)}`],
      ['a repeated key', `2:${key(7)}`],
      [
        'a repeated key in base64url',
        `2:${Buffer.alloc(32, 255).toString('base64')},3:${Buffer.alloc(32, 255).toString('base64url')}`,
      ],
    ])('refuses %s, without showing the key', (_, MFA_ENCRYPTION_KEYS) => {
      const input = { ...required, MFA_ENCRYPTION_KEYS };
      expect(failingFields(input)).toEqual(['MFA_ENCRYPTION_KEYS']);
      const shown = JSON.stringify(envSchema.safeParse(input).error?.issues);
      expect(shown).not.toContain(key(8));
    });

    it('requires the key of the active version', () => {
      expect(failing({ MFA_ENCRYPTION_ACTIVE_VERSION: '2' })).toEqual([
        'MFA_ENCRYPTION_KEYS',
      ]);
      expect(
        failing({
          MFA_ENCRYPTION_KEY: undefined,
          MFA_ENCRYPTION_KEYS: `2:${key(8)}`,
        }),
      ).toEqual(['MFA_ENCRYPTION_KEY']);
    });
  });

  describe('EMAIL_VERIFICATION_URL', () => {
    it.each([
      undefined,
      '',
      'not a url',
      'ftp://ceylora.example/verify-email',
      'http://localhost:5173/verify-email#token=abc',
    ])('rejects %j', (value) => {
      expect(
        failingFields({ ...required, EMAIL_VERIFICATION_URL: value }),
      ).toContain('EMAIL_VERIFICATION_URL');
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
        ...required,
        NODE_ENV: 'production',
        EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
        ADMIN_INVITATION_URL: 'https://ceylora.example/admin/join',
        ADMIN_SIGN_IN_LINK_URL: 'https://ceylora.example/admin/link',
        PASSWORD_RESET_URL: 'https://ceylora.example/reset',
      });

      expect(result.success).toBe(true);
    });
  });

  describe('ADMIN_INVITATION_URL', () => {
    it.each(['', 'not a url', 'https://ceylora.example/join#x'])(
      'rejects %j',
      (value) => {
        expect(
          failingFields({ ...required, ADMIN_INVITATION_URL: value }),
        ).toContain('ADMIN_INVITATION_URL');
      },
    );

    it.each([undefined, 'http://ceylora.example/join'])(
      'must be set to an https URL in production: %j',
      (value) => {
        expect(
          failingFields({
            ...required,
            NODE_ENV: 'production',
            EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
            ADMIN_INVITATION_URL: value,
            ADMIN_SIGN_IN_LINK_URL: 'https://ceylora.example/link',
            PASSWORD_RESET_URL: 'https://ceylora.example/reset',
          }),
        ).toEqual(['ADMIN_INVITATION_URL']);
      },
    );
  });

  describe('ADMIN_SIGN_IN_LINK_URL', () => {
    it.each(['', 'not a url', 'https://ceylora.example/link#x'])(
      'rejects %j',
      (value) => {
        expect(
          failingFields({ ...required, ADMIN_SIGN_IN_LINK_URL: value }),
        ).toContain('ADMIN_SIGN_IN_LINK_URL');
      },
    );

    it.each([undefined, 'http://ceylora.example/link'])(
      'must be set to an https URL in production: %j',
      (value) => {
        expect(
          failingFields({
            ...required,
            NODE_ENV: 'production',
            EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
            ADMIN_INVITATION_URL: 'https://ceylora.example/join',
            ADMIN_SIGN_IN_LINK_URL: value,
            PASSWORD_RESET_URL: 'https://ceylora.example/reset',
          }),
        ).toEqual(['ADMIN_SIGN_IN_LINK_URL']);
      },
    );
  });

  describe('PASSWORD_RESET_URL', () => {
    it.each(['', 'not a url', 'https://ceylora.example/reset#x'])(
      'rejects %j',
      (value) => {
        expect(
          failingFields({ ...required, PASSWORD_RESET_URL: value }),
        ).toContain('PASSWORD_RESET_URL');
      },
    );

    it.each([undefined, 'http://ceylora.example/reset'])(
      'must be set to an https URL in production: %j',
      (value) => {
        expect(
          failingFields({
            ...required,
            NODE_ENV: 'production',
            EMAIL_VERIFICATION_URL: 'https://ceylora.example/verify-email',
            ADMIN_INVITATION_URL: 'https://ceylora.example/join',
            ADMIN_SIGN_IN_LINK_URL: 'https://ceylora.example/link',
            PASSWORD_RESET_URL: value,
          }),
        ).toEqual(['PASSWORD_RESET_URL']);
      },
    );
  });

  describe('JWT settings', () => {
    it.each([undefined, '', 'x'.repeat(31)])(
      'rejects a missing or short JWT_ACCESS_SECRET: %j',
      (value) => {
        expect(
          failingFields({ ...required, JWT_ACCESS_SECRET: value }),
        ).toContain('JWT_ACCESS_SECRET');
      },
    );

    it('accepts a 32-character secret', () => {
      expect(
        failingFields({ ...required, JWT_ACCESS_SECRET: 'x'.repeat(32) }),
      ).toEqual([]);
    });

    it('coerces TTLs from strings', () => {
      const env = envSchema.parse({
        ...required,
        JWT_ACCESS_TTL_SECONDS: '600',
        REFRESH_TOKEN_TTL_DAYS: '14',
      });

      expect(env.JWT_ACCESS_TTL_SECONDS).toBe(600);
      expect(env.REFRESH_TOKEN_TTL_DAYS).toBe(14);
    });

    it.each([
      ['JWT_ACCESS_TTL_SECONDS', '59'],
      ['JWT_ACCESS_TTL_SECONDS', '3601'],
      ['JWT_ACCESS_TTL_SECONDS', 'abc'],
      ['REFRESH_TOKEN_TTL_DAYS', '0'],
      ['REFRESH_TOKEN_TTL_DAYS', '91'],
    ])('rejects %s=%j', (field, value) => {
      expect(failingFields({ ...required, [field]: value })).toContain(field);
    });
  });
});
