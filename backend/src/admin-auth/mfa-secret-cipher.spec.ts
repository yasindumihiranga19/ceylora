import type { ConfigService } from '@nestjs/config';
import { randomBytes } from 'node:crypto';
import type { Env } from '../config/env.schema.js';
import { MfaSecretCipher } from './mfa-secret-cipher.js';
import { encodeBase32, generateTotpSecret } from './totp.js';

const cipherWith = (key: Buffer) =>
  new MfaSecretCipher({
    get: () => key.toString('base64'),
  } as unknown as ConfigService<Env, true>);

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
});
