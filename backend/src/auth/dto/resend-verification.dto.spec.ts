import { resendVerificationSchema } from './resend-verification.dto.js';

const messagesFor = (input: unknown): string[] => {
  const result = resendVerificationSchema.safeParse(input);
  return result.success ? [] : result.error.issues.map((i) => i.message);
};

describe('resendVerificationSchema', () => {
  it('trims and lowercases the email, like registration', () => {
    expect(
      resendVerificationSchema.parse({ email: '  Nimal@Ceylora.Example ' }),
    ).toEqual({ email: 'nimal@ceylora.example' });
  });

  it.each([
    [{}, 'Email is required'],
    [{ email: 'nimal' }, 'Email must be a valid email address'],
    [{ email: 'nimal@ceylora' }, 'Email must be a valid email address'],
  ])('rejects %j', (input, message) => {
    expect(messagesFor(input)).toEqual([message]);
  });

  it('rejects unknown fields', () => {
    const result = resendVerificationSchema.safeParse({
      email: 'nimal@ceylora.example',
      force: true,
    });

    expect(result.error?.issues[0]?.code).toBe('unrecognized_keys');
  });
});
