import { type HttpException, Logger } from '@nestjs/common';
import type { TokenService } from '../auth/token.service.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import { AccessVerificationService } from './access-verification.service.js';

const NOW = new Date('2026-12-30T10:00:00.000Z');
const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const SESSION_ID = '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a';
const claims = { sub: USER_ID, sid: SESSION_ID, role: 'CUSTOMER' };

const session = {
  id: SESSION_ID,
  revokedAt: null as Date | null,
  expiresAt: new Date(NOW.getTime() + 1000),
};
const user = {
  id: USER_ID,
  isActive: true,
  roles: [{ role: { name: 'CUSTOMER' } }],
  sessions: [session],
};

describe('AccessVerificationService', () => {
  const tokens = { verifyAccessToken: vi.fn() };
  const prisma = { user: { findUnique: vi.fn() } };
  const service = new AccessVerificationService(
    tokens as unknown as TokenService,
    prisma as unknown as PrismaService,
  );
  let logged: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.clearAllMocks();
    logged = vi.spyOn(Logger.prototype, 'error').mockReturnValue(undefined);
    tokens.verifyAccessToken.mockResolvedValue(claims);
    prisma.user.findUnique.mockResolvedValue(user);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const denial = async () => {
    const error = await service.verify('token', NOW).then(
      () => {
        throw new Error('Expected access to be denied');
      },
      (reason: unknown) => reason as HttpException,
    );
    const { code } = error.getResponse() as { code: string };
    return [error.getStatus(), code];
  };

  it('returns the verified user', async () => {
    await expect(service.verify('token', NOW)).resolves.toEqual({
      id: USER_ID,
      sessionId: SESSION_ID,
      role: 'CUSTOMER',
    });
  });

  it('reads user, role and only the named session in one query', async () => {
    await service.verify('token', NOW);

    expect(prisma.user.findUnique).toHaveBeenCalledTimes(1);
    expect(prisma.user.findUnique).toHaveBeenCalledWith({
      where: { id: USER_ID },
      select: expect.objectContaining({
        sessions: expect.objectContaining({
          where: { id: SESSION_ID },
        }) as object,
      }) as object,
    });
  });

  it('takes the role from the database, not from the token', async () => {
    tokens.verifyAccessToken.mockResolvedValue({
      ...claims,
      role: 'SENIOR_SUPER_ADMIN',
    });

    await expect(service.verify('token', NOW)).resolves.toMatchObject({
      role: 'CUSTOMER',
    });
  });

  it.each(['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'])(
    'accepts a %s only on a session started with MFA',
    async (name) => {
      prisma.user.findUnique.mockResolvedValue({
        ...user,
        roles: [{ role: { name } }],
      });
      expect(await denial()).toEqual([403, 'MFA_REQUIRED']);

      tokens.verifyAccessToken.mockResolvedValue({ ...claims, mfa: true });
      await expect(service.verify('token', NOW)).resolves.toMatchObject({
        role: name,
      });
    },
  );

  it('rejects an invalid token without querying the database', async () => {
    tokens.verifyAccessToken.mockRejectedValue(new Error('jwt expired'));

    expect(await denial()).toEqual([401, 'UNAUTHORIZED']);
    expect(prisma.user.findUnique).not.toHaveBeenCalled();
  });

  it.each([{ sub: 'not-a-uuid' }, { sid: 'not-a-uuid' }])(
    'rejects malformed ids %o without querying the database',
    async (override) => {
      tokens.verifyAccessToken.mockResolvedValue({ ...claims, ...override });

      expect(await denial()).toEqual([401, 'UNAUTHORIZED']);
      expect(prisma.user.findUnique).not.toHaveBeenCalled();
    },
  );

  it.each([
    ['an unknown user', null, 401, 'UNAUTHORIZED'],
    ['a disabled user', { ...user, isActive: false }, 403, 'ACCOUNT_DISABLED'],
    [
      'a session that is not theirs',
      { ...user, sessions: [] },
      401,
      'UNAUTHORIZED',
    ],
    [
      'a revoked session',
      { ...user, sessions: [{ ...session, revokedAt: NOW }] },
      401,
      'SESSION_REVOKED',
    ],
    [
      'a session expiring exactly now',
      { ...user, sessions: [{ ...session, expiresAt: NOW }] },
      401,
      'UNAUTHORIZED',
    ],
    ['a user without a role', { ...user, roles: [] }, 403, 'FORBIDDEN'],
  ])('rejects %s', async (_case, found, status, code) => {
    prisma.user.findUnique.mockResolvedValue(found);

    expect(await denial()).toEqual([status, code]);
  });

  it('answers 503 when the database fails, without logging its message', async () => {
    prisma.user.findUnique.mockRejectedValue(
      Object.assign(new Error('postgresql://admin:hunter2@db'), {
        code: 'P1001',
      }),
    );

    expect(await denial()).toEqual([503, 'SERVICE_UNAVAILABLE']);
    const output = JSON.stringify(logged.mock.calls);
    expect(output).toContain('P1001');
    expect(output).not.toContain('hunter2');
  });
});
