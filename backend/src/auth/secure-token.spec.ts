import {
  generateSecureToken,
  hashSecureToken,
  SECURE_TOKEN_PATTERN,
} from './secure-token.js';

describe('generateSecureToken', () => {
  it('produces 43 base64url characters (256 bits)', () => {
    const token = generateSecureToken();

    expect(token).toHaveLength(43);
    expect(token).toMatch(SECURE_TOKEN_PATTERN);
  });

  it('produces a different token every time', () => {
    const tokens = new Set(
      Array.from({ length: 1000 }, () => generateSecureToken()),
    );

    expect(tokens.size).toBe(1000);
  });
});

describe('hashSecureToken', () => {
  it('is SHA-256 as 64 lowercase hex characters', () => {
    // Standard SHA-256 test vector.
    expect(hashSecureToken('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('is deterministic, so a token can be looked up by its hash', () => {
    const token = generateSecureToken();

    expect(hashSecureToken(token)).toBe(hashSecureToken(token));
  });

  it('never equals or contains the token itself', () => {
    const token = generateSecureToken();
    const hashed = hashSecureToken(token);

    expect(hashed).toMatch(/^[0-9a-f]{64}$/);
    expect(hashed).not.toContain(token);
  });
});
