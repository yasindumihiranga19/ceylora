import { generateSecureToken } from '../secure-token.js';
import { verifyEmailSchema } from './verify-email.dto.js';

const PASSWORD = 'Cinnamon#2026';

const messagesFor = (input: unknown): string[] => {
  const result = verifyEmailSchema.safeParse(input);
  return result.success ? [] : result.error.issues.map((i) => i.message);
};

describe('verifyEmailSchema', () => {
  it('accepts a generated token and a password unchanged', () => {
    const input = {
      token: generateSecureToken(),
      password: ' Cinnamon#2026 ',
    };

    expect(verifyEmailSchema.parse(input)).toEqual(input);
  });

  it.each([
    [undefined, 'Token is required'],
    [42, 'Token must be a string'],
    ['', 'Token is not a valid verification token'],
    ['a'.repeat(42), 'Token is not a valid verification token'],
    ['a'.repeat(44), 'Token is not a valid verification token'],
    [`${'a'.repeat(42)}=`, 'Token is not a valid verification token'],
    [` ${'a'.repeat(42)}`, 'Token is not a valid verification token'],
  ])('rejects the token %j', (token, message) => {
    expect(messagesFor({ token, password: PASSWORD })).toEqual([message]);
  });

  it.each([
    [undefined, 'Password is required'],
    ['Aa1!aaa', 'Password must be at least 8 characters'],
    ['aaaaaa1!', 'Password must contain at least one uppercase letter'],
    ['AAAAAA1!', 'Password must contain at least one lowercase letter'],
    ['Aaaaaaa!', 'Password must contain at least one digit'],
    ['Aaaaaaa1', 'Password must contain at least one special character'],
    ['Aaaa aa1', 'Password must contain at least one special character'],
    ['Aa1!' + 'x'.repeat(125), 'Password must be at most 128 characters'],
  ])('rejects the password %j', (password, message) => {
    expect(messagesFor({ token: generateSecureToken(), password })).toEqual([
      message,
    ]);
  });

  it('reports every unmet password rule at once', () => {
    expect(
      messagesFor({ token: generateSecureToken(), password: 'abc' }),
    ).toEqual([
      'Password must be at least 8 characters',
      'Password must contain at least one uppercase letter',
      'Password must contain at least one digit',
      'Password must contain at least one special character',
    ]);
  });

  it('rejects unknown fields', () => {
    const result = verifyEmailSchema.safeParse({
      token: generateSecureToken(),
      password: PASSWORD,
      userId: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
    });

    expect(result.error?.issues[0]?.code).toBe('unrecognized_keys');
  });
});
