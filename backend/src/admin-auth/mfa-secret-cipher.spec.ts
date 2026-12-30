import { ConfigService } from '@nestjs/config';
import { randomBytes } from 'node:crypto';
import { keyVersionOf, MfaSecretCipher } from './mfa-secret-cipher.js';
import { encodeBase32, generateTotpSecret } from './totp.js';

const cipherWith = (key?: Buffer, others: string[] = [], active = 1) =>
  new MfaSecretCipher(
    new ConfigService({
      MFA_ENCRYPTION_KEY: key?.toString('base64'),
      MFA_ENCRYPTION_KEYS: others,
      MFA_ENCRYPTION_ACTIVE_VERSION: active,
    }) as ConstructorParameters<typeof MfaSecretCipher>[0],
  );

describe('MfaSecretCipher', () => {
  const cipher = cipherWith(randomBytes(32));
  const secret = generateTotpSecret();

  it('decrypts what it encrypted, for the same user', () => {
    const stored = cipher.encrypt(secret, 'user-1');
    expect(cipher.decrypt(stored, 'user-1').equals(secret)).toBe(true);
  });

  it('stores no readable form of the secret and fits the column', () => {
    const stored = cipher.encrypt(secret, 'user-1');
    for (const form of [
      secret.toString('base64url'),
      secret.toString('hex'),
      encodeBase32(secret),
    ]) {
      expect(stored).not.toContain(form);
    }
    expect(stored.length).toBeLessThanOrEqual(255);
  });

  it('uses a new nonce every time', () => {
    expect(cipher.encrypt(secret, 'user-1')).not.toBe(
      cipher.encrypt(secret, 'user-1'),
    );
  });

  it("refuses another user's row, another key and altered data", () => {
    const stored = cipher.encrypt(secret, 'user-1');
    const parts = stored.split('.');
    const flipped = Buffer.from(parts[2], 'base64url');
    flipped[0] ^= 1;
    const altered = [
      parts[0],
      parts[1],
      flipped.toString('base64url'),
      parts[3],
    ].join('.');

    expect(() => cipher.decrypt(stored, 'user-2')).toThrow();
    expect(() =>
      cipherWith(randomBytes(32)).decrypt(stored, 'user-1'),
    ).toThrow();
    expect(() => cipher.decrypt(altered, 'user-1')).toThrow();
    expect(() => cipher.decrypt('plain', 'user-1')).toThrow('unknown format');
    // A truncated tag would make forgery easier.
    const shortTag = [...parts.slice(0, 3), parts[3].slice(0, 8)].join('.');
    expect(() => cipher.decrypt(shortTag, 'user-1')).toThrow();
  });

  describe('with several key versions', () => {
    const key1 = randomBytes(32);
    const second = `2:${randomBytes(32).toString('base64')}`;
    const before = cipherWith(key1);
    const during = cipherWith(key1, [second], 2);
    const after = cipherWith(undefined, [second], 2);

    it('decrypts a value written before keys had versions', () => {
      // Written by the code of commit e37c3cc, with a throwaway key.
      const stored =
        'v1.OW4wSvm5sx01MFW1.9-xWyWakXLbKw9sDmLxcOrIuf6g.7tYuG9Fw0pxjZ6HAorNV9Q';
      const key = Buffer.alloc(32, 7);
      const userId = '7b977d32-6cac-4c2a-a706-a82b2c2405e6';
      const expected = Buffer.from('12345678901234567890');

      expect(cipherWith(key).decrypt(stored, userId)).toEqual(expected);
      const rotating = cipherWith(key, [second], 2);
      expect(rotating.decrypt(stored, userId)).toEqual(expected);
      const renewed = rotating.reencrypt(stored, userId);
      expect(after.decrypt(renewed, userId)).toEqual(expected);
    });

    it('decrypts each value with the key it names', () => {
      const old = before.encrypt(secret, 'user-1');
      const renewed = during.encrypt(secret, 'user-1');

      expect([old, renewed].map(keyVersionOf)).toEqual(['v1', 'v2']);
      expect(during.decrypt(old, 'user-1')).toEqual(secret);
      expect(during.decrypt(renewed, 'user-1')).toEqual(secret);
      expect(after.decrypt(renewed, 'user-1')).toEqual(secret);
    });

    it('re-encrypts for the same user only', () => {
      const old = before.encrypt(secret, 'user-1');
      const renewed = during.reencrypt(old, 'user-1');

      expect(keyVersionOf(renewed)).toBe('v2');
      expect(after.decrypt(renewed, 'user-1')).toEqual(secret);
      expect(() => after.decrypt(renewed, 'user-2')).toThrow();
      expect(() => during.reencrypt(old, 'user-2')).toThrow();
    });

    it('never tries another key', () => {
      const old = before.encrypt(secret, 'user-1');

      expect(() => after.decrypt(old, 'user-1')).toThrow('version v1');
      expect(() =>
        during.decrypt(old.replace('v1.', 'v2.'), 'user-1'),
      ).toThrow();
      expect(() => during.decrypt(old.replace('v1.', 'v3.'), 'user-1')).toThrow(
        'version v3',
      );
    });

    it('does not start without the active key', () => {
      expect(() => cipherWith(key1, [], 2)).toThrow('version v2');
      expect(() => cipherWith(undefined, [second], 1)).toThrow('version v1');
    });
  });
});
