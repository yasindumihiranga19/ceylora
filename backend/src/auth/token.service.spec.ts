import { ConfigService } from '@nestjs/config';
import { JwtModule, JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import type { Env } from '../config/env.schema.js';
import {
  JWT_AUDIENCE,
  JWT_ISSUER,
  jwtModuleOptions,
  TokenService,
} from './token.service.js';

const SECRET = 'unit-test-secret-that-is-at-least-32-chars';
const TTL_SECONDS = 900;
const NOW = new Date('2026-12-22T10:00:00.000Z');
const claims = {
  sub: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
  sid: '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a',
  role: 'CUSTOMER' as const,
};

const config = {
  get: vi.fn(
    (key: string) =>
      ({ JWT_ACCESS_SECRET: SECRET, JWT_ACCESS_TTL_SECONDS: TTL_SECONDS })[key],
  ),
};

/** Decodes the header and payload without verifying, to inspect them. */
const decode = (token: string) => {
  const [header, payload] = token.split('.');
  const parse = (part: string) =>
    JSON.parse(Buffer.from(part, 'base64url').toString()) as Record<
      string,
      unknown
    >;
  return { header: parse(header), payload: parse(payload) };
};

describe('TokenService', () => {
  let service: TokenService;
  let jwt: JwtService;

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);

    const moduleRef = await Test.createTestingModule({
      imports: [
        JwtModule.registerAsync({
          useFactory: () =>
            jwtModuleOptions(config as unknown as ConfigService<Env, true>),
        }),
      ],
      providers: [TokenService, { provide: ConfigService, useValue: config }],
    }).compile();

    service = moduleRef.get(TokenService);
    jwt = moduleRef.get(JwtService);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('signs an HS256 token with subject, session, role, issuer, audience and a 15-minute expiry', async () => {
    const { accessToken, expiresIn } = await service.signAccessToken(claims);

    const { header, payload } = decode(accessToken);
    expect(expiresIn).toBe(TTL_SECONDS);
    expect(header).toEqual({ alg: 'HS256', typ: 'JWT' });
    expect(payload).toEqual({
      sub: claims.sub,
      sid: claims.sid,
      role: 'CUSTOMER',
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      iat: NOW.getTime() / 1000,
      exp: NOW.getTime() / 1000 + TTL_SECONDS,
    });
  });

  it('carries no personal or secret data', async () => {
    const { accessToken } = await service.signAccessToken(claims);

    expect(Object.keys(decode(accessToken).payload).sort()).toEqual(
      ['aud', 'exp', 'iat', 'iss', 'role', 'sid', 'sub'].sort(),
    );
  });

  it('verifies its own tokens', async () => {
    const { accessToken } = await service.signAccessToken(claims);

    await expect(service.verifyAccessToken(accessToken)).resolves.toEqual(
      claims,
    );
  });

  it('accepts a token just before it expires', async () => {
    const { accessToken } = await service.signAccessToken(claims);
    vi.setSystemTime(NOW.getTime() + (TTL_SECONDS - 1) * 1000);

    await expect(service.verifyAccessToken(accessToken)).resolves.toEqual(
      claims,
    );
  });

  it('carries the MFA mark only when it was signed in', async () => {
    const plain = await service.signAccessToken(claims);
    const mfa = await service.signAccessToken({ ...claims, mfa: true });

    expect(decode(plain.accessToken).payload).not.toHaveProperty('mfa');
    await expect(
      service.verifyAccessToken(plain.accessToken),
    ).resolves.not.toHaveProperty('mfa');
    await expect(
      service.verifyAccessToken(mfa.accessToken),
    ).resolves.toHaveProperty('mfa', true);
  });

  it('rejects a token once it has expired', async () => {
    const { accessToken } = await service.signAccessToken(claims);
    vi.setSystemTime(NOW.getTime() + (TTL_SECONDS + 1) * 1000);

    await expect(service.verifyAccessToken(accessToken)).rejects.toThrow(
      'jwt expired',
    );
  });

  it('rejects a tampered payload', async () => {
    const { accessToken } = await service.signAccessToken(claims);
    const [header, , signature] = accessToken.split('.');
    const forged = Buffer.from(
      JSON.stringify({
        ...decode(accessToken).payload,
        role: 'SENIOR_SUPER_ADMIN',
      }),
    ).toString('base64url');

    await expect(
      service.verifyAccessToken(`${header}.${forged}.${signature}`),
    ).rejects.toThrow('invalid signature');
  });

  it('rejects an unsigned "alg: none" token', async () => {
    const part = (value: object) =>
      Buffer.from(JSON.stringify(value)).toString('base64url');
    const unsigned = `${part({ alg: 'none', typ: 'JWT' })}.${part({
      ...claims,
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      exp: NOW.getTime() / 1000 + 60,
    })}.`;

    await expect(service.verifyAccessToken(unsigned)).rejects.toThrow();
  });

  it.each([
    ['another algorithm', { algorithm: 'HS512' as const }, 'invalid algorithm'],
    ['another secret', { secret: 'x'.repeat(40) }, 'invalid signature'],
    ['another issuer', { issuer: 'someone-else' }, 'jwt issuer invalid'],
    ['another audience', { audience: 'someone-else' }, 'jwt audience invalid'],
  ])('rejects a token signed with %s', async (_case, options, message) => {
    const token = await jwt.signAsync(
      { sid: claims.sid, role: claims.role },
      { subject: claims.sub, expiresIn: 60, ...options },
    );

    await expect(service.verifyAccessToken(token)).rejects.toThrow(message);
  });

  it('rejects a valid token that lacks the session claim', async () => {
    const token = await jwt.signAsync(
      { role: 'CUSTOMER' },
      { subject: claims.sub, expiresIn: 60 },
    );

    await expect(service.verifyAccessToken(token)).rejects.toThrow(
      'missing required claims',
    );
  });
});
