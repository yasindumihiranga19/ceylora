import { registerSchema } from './register.dto.js';

const valid = {
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  phoneNumber: '+94771234567',
};

/** Messages reported for one field, or [] if it passed. */
const errorsFor = (input: unknown, field: string): string[] => {
  const result = registerSchema.safeParse(input);
  if (result.success) return [];
  return result.error.issues
    .filter((issue) => issue.path[0] === field)
    .map((issue) => issue.message);
};

describe('registerSchema', () => {
  describe('valid input', () => {
    it('accepts a complete registration', () => {
      expect(registerSchema.parse(valid)).toEqual(valid);
    });

    it('accepts only the required fields', () => {
      const { firstName, email } = valid;

      expect(registerSchema.parse({ firstName, email })).toEqual({
        firstName,
        email,
      });
    });

    it('trims text fields', () => {
      const parsed = registerSchema.parse({
        ...valid,
        firstName: '  Nimal ',
        lastName: ' Perera  ',
        phoneNumber: ' +94771234567 ',
      });

      expect(parsed.firstName).toBe('Nimal');
      expect(parsed.lastName).toBe('Perera');
      expect(parsed.phoneNumber).toBe('+94771234567');
    });

    it('trims and lowercases the email', () => {
      const parsed = registerSchema.parse({
        ...valid,
        email: '  Nimal@Ceylora.Example ',
      });

      expect(parsed.email).toBe('nimal@ceylora.example');
    });

    it('treats blank optional fields as not provided', () => {
      const parsed = registerSchema.parse({
        ...valid,
        lastName: '   ',
        phoneNumber: '',
      });

      expect(parsed.lastName).toBeUndefined();
      expect(parsed.phoneNumber).toBeUndefined();
    });

    it('accepts fields at their maximum length', () => {
      const result = registerSchema.safeParse({
        ...valid,
        firstName: 'a'.repeat(100),
        lastName: 'b'.repeat(100),
        phoneNumber: '1'.repeat(20),
      });

      expect(result.success).toBe(true);
    });
  });

  describe('firstName', () => {
    it.each([
      [undefined, 'First name is required'],
      ['', 'First name is required'],
      ['   ', 'First name is required'],
      [42, 'First name must be a string'],
      ['a'.repeat(101), 'First name must be at most 100 characters'],
    ])('rejects %j', (firstName, message) => {
      expect(errorsFor({ ...valid, firstName }, 'firstName')).toEqual([
        message,
      ]);
    });
  });

  describe('lastName', () => {
    it('rejects more than 100 characters', () => {
      expect(
        errorsFor({ ...valid, lastName: 'a'.repeat(101) }, 'lastName'),
      ).toEqual(['Last name must be at most 100 characters']);
    });
  });

  describe('email', () => {
    it.each([
      [undefined, 'Email is required'],
      ['', 'Email must be a valid email address'],
      ['nimal', 'Email must be a valid email address'],
      ['nimal@', 'Email must be a valid email address'],
      ['nimal@ceylora', 'Email must be a valid email address'],
      ['nimal @ceylora.example', 'Email must be a valid email address'],
    ])('rejects %j', (email, message) => {
      expect(errorsFor({ ...valid, email }, 'email')).toEqual([message]);
    });

    it('rejects more than 255 characters', () => {
      const email = `${'a'.repeat(64)}@${'b'.repeat(190)}.lk`;

      expect(errorsFor({ ...valid, email }, 'email')).toContain(
        'Email must be at most 255 characters',
      );
    });
  });

  describe('phoneNumber', () => {
    it('rejects more than 20 characters', () => {
      expect(
        errorsFor({ ...valid, phoneNumber: '1'.repeat(21) }, 'phoneNumber'),
      ).toEqual(['Phone number must be at most 20 characters']);
    });
  });

  describe('unknown fields', () => {
    it.each([
      { role: 'SENIOR_SUPER_ADMIN' },
      { isEmailVerified: true },
      { password: 'Cinnamon#2026' },
    ])('rejects %o', (extra) => {
      const result = registerSchema.safeParse({ ...valid, ...extra });

      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.code).toBe('unrecognized_keys');
    });
  });
});
