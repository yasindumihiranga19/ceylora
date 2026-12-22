import { generateSecureToken } from '../secure-token.js';
import { verifyEmailSchema } from './verify-email.dto.js';

const messagesFor = (input: unknown): string[] => {
  const result = verifyEmailSchema.safeParse(input);
  return result.success ? [] : result.error.issues.map((i) => i.message);
};

describe('verifyEmailSchema', () => {
  it('accepts a generated token unchanged', () => {
    const token = generateSecureToken();

    expect(verifyEmailSchema.parse({ token })).toEqual({ token });
  });

  it.each([
    [{}, 'Token is required'],
    [{ token: 42 }, 'Token must be a string'],
    [{ token: '' }, 'Token is not a valid verification token'],
    [{ token: 'a'.repeat(42) }, 'Token is not a valid verification token'],
    [{ token: 'a'.repeat(44) }, 'Token is not a valid verification token'],
    [
      { token: `${'a'.repeat(42)}=` },
      'Token is not a valid verification token',
    ],
    [
      { token: ` ${'a'.repeat(42)}` },
      'Token is not a valid verification token',
    ],
  ])('rejects %j', (input, message) => {
    expect(messagesFor(input)).toEqual([message]);
  });

  it('rejects unknown fields', () => {
    const result = verifyEmailSchema.safeParse({
      token: generateSecureToken(),
      userId: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
    });

    expect(result.error?.issues[0]?.code).toBe('unrecognized_keys');
  });
});
