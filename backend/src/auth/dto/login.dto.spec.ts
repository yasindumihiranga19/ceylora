import { loginSchema } from './login.dto.js';

const messagesFor = (input: unknown): string[] => {
  const result = loginSchema.safeParse(input);
  return result.success ? [] : result.error.issues.map((i) => i.message);
};

describe('loginSchema', () => {
  it('normalizes the email and keeps the password exactly as typed', () => {
    expect(
      loginSchema.parse({
        email: '  Nimal@Ceylora.Example ',
        password: ' any password ',
      }),
    ).toEqual({ email: 'nimal@ceylora.example', password: ' any password ' });
  });

  it('does not apply registration complexity rules', () => {
    expect(
      loginSchema.safeParse({ email: 'nimal@ceylora.example', password: 'a' })
        .success,
    ).toBe(true);
  });

  it.each([
    [{ password: 'Cinnamon#2026' }, 'Email is required'],
    [{ email: 'nimal', password: 'x' }, 'Email must be a valid email address'],
    [{ email: 'nimal@ceylora.example' }, 'Password is required'],
    [{ email: 'nimal@ceylora.example', password: '' }, 'Password is required'],
    [
      { email: 'nimal@ceylora.example', password: 7 },
      'Password must be a string',
    ],
    [
      { email: 'nimal@ceylora.example', password: 'a'.repeat(129) },
      'Password must be at most 128 characters',
    ],
  ])('rejects %j', (input, message) => {
    expect(messagesFor(input)).toEqual([message]);
  });

  it('rejects unknown fields', () => {
    const result = loginSchema.safeParse({
      email: 'nimal@ceylora.example',
      password: 'x',
      role: 'SENIOR_SUPER_ADMIN',
    });

    expect(result.error?.issues[0]?.code).toBe('unrecognized_keys');
  });
});
