import {
  buildOtpauthUri,
  encodeBase32,
  generateTotpSecret,
  matchTotpStep,
  totpCode,
  totpStepAt,
} from './totp.js';

// The SHA-1 key from RFC 6238, Appendix B.
const SECRET = Buffer.from('12345678901234567890');
const NOW = new Date('2026-12-30T10:00:00.000Z');
const STEP = totpStepAt(NOW);

describe('TOTP', () => {
  it.each([
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ])('matches the RFC 6238 test vector at %i seconds', (seconds, code) => {
    expect(totpCode(SECRET, totpStepAt(new Date(seconds * 1000)))).toBe(code);
  });

  it.each([
    ['', ''],
    ['f', 'MY'],
    ['fo', 'MZXQ'],
    ['foo', 'MZXW6'],
    ['foob', 'MZXW6YQ'],
    ['fooba', 'MZXW6YTB'],
    ['foobar', 'MZXW6YTBOI'],
  ])('encodes the RFC 4648 base32 vector %j', (input, output) => {
    expect(encodeBase32(Buffer.from(input))).toBe(output);
  });

  it('generates a different 160-bit secret each time', () => {
    const first = generateTotpSecret();
    expect(first).toHaveLength(20);
    expect(first.equals(generateTotpSecret())).toBe(false);
  });

  it('accepts the current code and one step of drift, and names the step', () => {
    for (const step of [STEP - 1, STEP, STEP + 1]) {
      expect(matchTotpStep(SECRET, totpCode(SECRET, step), NOW)).toBe(step);
    }
  });

  it('rejects codes outside the window, wrong codes and wrong lengths', () => {
    for (const step of [STEP - 2, STEP + 2]) {
      expect(matchTotpStep(SECRET, totpCode(SECRET, step), NOW)).toBeNull();
    }
    const wrong = totpCode(SECRET, STEP + 100);
    expect(matchTotpStep(SECRET, wrong, NOW)).toBeNull();
    expect(matchTotpStep(SECRET, '', NOW)).toBeNull();
    expect(matchTotpStep(SECRET, `${totpCode(SECRET, STEP)}0`, NOW)).toBeNull();
  });

  it('builds a URI authenticator apps understand', () => {
    const uri = new URL(buildOtpauthUri(SECRET, 'admin+1@ceylora.example'));

    expect(uri.protocol).toBe('otpauth:');
    expect(uri.host).toBe('totp');
    expect(uri.pathname).toBe('/CEYLORA:admin%2B1%40ceylora.example');
    expect(Object.fromEntries(uri.searchParams)).toEqual({
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      issuer: 'CEYLORA',
      algorithm: 'SHA1',
      digits: '6',
      period: '30',
    });
  });
});
