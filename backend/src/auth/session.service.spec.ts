import { Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { PrismaService } from '../prisma/prisma.service.js';
import { generateSecureToken, hashSecureToken } from './secure-token.js';
import { REFRESH_TOKEN_PATTERN, SessionService } from './session.service.js';

const NOW = new Date('2026-12-22T10:00:00.000Z');
const DAY_MS = 24 * 60 * 60 * 1000;
const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const SESSION_ID = '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a';
const SECRET = generateSecureToken();
const RAW = `${SESSION_ID}.${SECRET}`;
const SESSION_EXPIRES = new Date(NOW.getTime() + 5 * DAY_MS);

const eligibleUser = {
  id: USER_ID,
  isActive: true,
  isEmailVerified: true,
  roles: [{ role: { name: 'CUSTOMER' } }],
};

describe('SessionService', () => {
  let service: SessionService;

  const tx = {
    session: {
      updateMany: vi.fn(),
      findUniqueOrThrow: vi.fn(),
      findUnique: vi.fn(),
      update: vi.fn(),
    },
    adminSession: { findUnique: vi.fn() },
  };
  const prisma = {
    session: { create: vi.fn(), updateMany: vi.fn() },
    $transaction: vi.fn((callback: (client: typeof tx) => unknown) =>
      callback(tx),
    ),
  };
  const config = { get: vi.fn(() => 7) };

  beforeEach(async () => {
    vi.clearAllMocks();
    prisma.session.create.mockResolvedValue({ id: SESSION_ID });
    tx.session.update.mockResolvedValue({});
    tx.adminSession.findUnique.mockResolvedValue(null);

    const moduleRef = await Test.createTestingModule({
      providers: [
        SessionService,
        { provide: PrismaService, useValue: prisma },
        { provide: ConfigService, useValue: config },
      ],
    }).compile();

    service = moduleRef.get(SessionService);
  });

  describe('create', () => {
    it('returns "<sessionId>.<secret>" and stores only the hash of the secret', async () => {
      const issued = await service.create(USER_ID, {}, NOW);

      expect(issued.token).toMatch(REFRESH_TOKEN_PATTERN);
      const [sessionId, secret] = issued.token.split('.');
      expect(issued.sessionId).toBe(sessionId);

      const { data } = prisma.session.create.mock.calls[0][0] as {
        data: Record<string, unknown>;
      };
      expect(data.id).toBe(sessionId);
      expect(data.refreshTokenHash).toBe(hashSecureToken(secret));
      expect(JSON.stringify(data)).not.toContain(secret);
    });

    it('expires 7 days after login', async () => {
      const issued = await service.create(USER_ID, {}, NOW);

      expect(issued.expiresAt).toEqual(new Date(NOW.getTime() + 7 * DAY_MS));
      expect(prisma.session.create.mock.calls[0][0].data.expiresAt).toEqual(
        issued.expiresAt,
      );
    });

    it('records device and IP, truncated to the column sizes', async () => {
      await service.create(
        USER_ID,
        { userAgent: 'u'.repeat(300), ipAddress: '1'.repeat(60) },
        NOW,
      );

      const { data } = prisma.session.create.mock.calls[0][0];
      expect(data.deviceInfo).toHaveLength(255);
      expect(data.ipAddress).toHaveLength(45);
      expect(data.userId).toBe(USER_ID);
    });

    it('stores missing or empty metadata as NULL', async () => {
      await service.create(USER_ID, { userAgent: '', ipAddress: undefined });

      const { data } = prisma.session.create.mock.calls[0][0];
      expect(data.deviceInfo).toBeUndefined();
      expect(data.ipAddress).toBeUndefined();
    });

    it('issues a different token for every session', async () => {
      const first = await service.create(USER_ID, {});
      const second = await service.create(USER_ID, {});

      expect(first.token).not.toBe(second.token);
      expect(first.sessionId).not.toBe(second.sessionId);
    });
  });

  describe('rotate', () => {
    describe('with the current secret', () => {
      beforeEach(() => {
        tx.session.updateMany.mockResolvedValue({ count: 1 });
        tx.session.findUniqueOrThrow.mockResolvedValue({
          expiresAt: SESSION_EXPIRES,
          user: eligibleUser,
        });
      });

      it('swaps the hash with one conditional update on a live session', async () => {
        const result = await service.rotate(RAW, NOW);

        expect(result.status).toBe('rotated');
        const args = tx.session.updateMany.mock.calls[0][0];
        expect(args.where).toEqual({
          id: SESSION_ID,
          refreshTokenHash: hashSecureToken(SECRET),
          revokedAt: null,
          expiresAt: { gt: NOW },
        });
        expect(Object.keys(args.data)).toEqual(['refreshTokenHash']);
      });

      it('returns a new token whose hash is the one stored', async () => {
        const result = await service.rotate(RAW, NOW);
        if (result.status !== 'rotated') throw new Error('not rotated');

        const [sessionId, newSecret] = result.refresh.token.split('.');
        expect(sessionId).toBe(SESSION_ID);
        expect(newSecret).not.toBe(SECRET);
        expect(tx.session.updateMany.mock.calls[0][0].data).toEqual({
          refreshTokenHash: hashSecureToken(newSecret),
        });
      });

      it('keeps the original expiry: rotation never extends the session', async () => {
        const result = await service.rotate(RAW, NOW);
        if (result.status !== 'rotated') throw new Error('not rotated');

        expect(result.refresh.expiresAt).toEqual(SESSION_EXPIRES);
        expect(tx.session.updateMany.mock.calls[0][0].data).not.toHaveProperty(
          'expiresAt',
        );
      });

      it('returns the user and role for the new access token', async () => {
        const result = await service.rotate(RAW, NOW);

        expect(result).toMatchObject({
          status: 'rotated',
          userId: USER_ID,
          role: 'CUSTOMER',
          mfa: false,
        });
        expect(tx.adminSession.findUnique).not.toHaveBeenCalled();
      });

      it.each(['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'])(
        'rotates a %s session that was started with MFA',
        async (name) => {
          tx.session.findUniqueOrThrow.mockResolvedValue({
            expiresAt: SESSION_EXPIRES,
            user: { ...eligibleUser, roles: [{ role: { name } }] },
          });
          tx.adminSession.findUnique.mockResolvedValue({
            sessionId: SESSION_ID,
          });

          await expect(service.rotate(RAW, NOW)).resolves.toMatchObject({
            status: 'rotated',
            role: name,
            mfa: true,
          });
        },
      );

      it('revokes the MFA session of a disabled admin', async () => {
        tx.session.findUniqueOrThrow.mockResolvedValue({
          expiresAt: SESSION_EXPIRES,
          user: {
            ...eligibleUser,
            isActive: false,
            roles: [{ role: { name: 'SENIOR_SUPER_ADMIN' } }],
          },
        });
        tx.adminSession.findUnique.mockResolvedValue({ sessionId: SESSION_ID });

        await expect(service.rotate(RAW, NOW)).resolves.toEqual({
          status: 'ineligible',
        });
      });

      it.each([
        ['deactivated', { ...eligibleUser, isActive: false }],
        [
          'now a SENIOR_SUPER_ADMIN',
          {
            ...eligibleUser,
            roles: [{ role: { name: 'SENIOR_SUPER_ADMIN' } }],
          },
        ],
        [
          'now a JUNIOR_SUPER_ADMIN',
          {
            ...eligibleUser,
            roles: [{ role: { name: 'JUNIOR_SUPER_ADMIN' } }],
          },
        ],
      ])('revokes the session if the user is %s', async (_case, user) => {
        tx.session.findUniqueOrThrow.mockResolvedValue({
          expiresAt: SESSION_EXPIRES,
          user,
        });

        await expect(service.rotate(RAW, NOW)).resolves.toEqual({
          status: 'ineligible',
        });
        expect(tx.session.update).toHaveBeenCalledWith({
          where: { id: SESSION_ID },
          data: { revokedAt: NOW },
        });
      });
    });

    describe('when the swap matches nothing', () => {
      let warn: ReturnType<typeof vi.spyOn>;

      beforeEach(() => {
        tx.session.updateMany.mockResolvedValue({ count: 0 });
        warn = vi
          .spyOn(Logger.prototype, 'warn')
          .mockImplementation(() => undefined);
      });

      afterEach(() => {
        warn.mockRestore();
      });

      it('treats an old secret for a live session as reuse and revokes the session', async () => {
        tx.session.findUnique.mockResolvedValue({
          userId: USER_ID,
          revokedAt: null,
          expiresAt: SESSION_EXPIRES,
        });

        await expect(service.rotate(RAW, NOW)).resolves.toEqual({
          status: 'reused',
        });
        expect(tx.session.update).toHaveBeenCalledWith({
          where: { id: SESSION_ID },
          data: { revokedAt: NOW },
        });
      });

      it('logs reuse with ids only, never the token', async () => {
        tx.session.findUnique.mockResolvedValue({
          userId: USER_ID,
          revokedAt: null,
          expiresAt: SESSION_EXPIRES,
        });

        await service.rotate(RAW, NOW);

        const logged = String(warn.mock.calls[0][0]);
        expect(logged).toContain(SESSION_ID);
        expect(logged).toContain(USER_ID);
        expect(logged).not.toContain(SECRET);
      });

      it.each([
        ['unknown', null],
        [
          'already revoked',
          { userId: USER_ID, revokedAt: NOW, expiresAt: SESSION_EXPIRES },
        ],
        [
          'expired',
          {
            userId: USER_ID,
            revokedAt: null,
            expiresAt: new Date(NOW.getTime() - 1),
          },
        ],
      ])(
        'reports an %s session as invalid without writing',
        async (_case, session) => {
          tx.session.findUnique.mockResolvedValue(session);

          await expect(service.rotate(RAW, NOW)).resolves.toEqual({
            status: 'invalid',
          });
          expect(tx.session.update).not.toHaveBeenCalled();
        },
      );

      it('lets only the first of two uses of one token succeed, then revokes', async () => {
        tx.session.updateMany
          .mockResolvedValueOnce({ count: 1 })
          .mockResolvedValueOnce({ count: 0 });
        tx.session.findUniqueOrThrow.mockResolvedValue({
          expiresAt: SESSION_EXPIRES,
          user: eligibleUser,
        });
        tx.session.findUnique.mockResolvedValue({
          userId: USER_ID,
          revokedAt: null,
          expiresAt: SESSION_EXPIRES,
        });

        expect((await service.rotate(RAW, NOW)).status).toBe('rotated');
        expect((await service.rotate(RAW, NOW)).status).toBe('reused');
      });
    });

    it.each([
      '',
      'not-a-token',
      SECRET,
      `${SESSION_ID}.`,
      `not-a-uuid.${SECRET}`,
      `${SESSION_ID}.${SECRET}x`,
      `${SESSION_ID.toUpperCase()}.${SECRET}`,
    ])(
      'rejects malformed token %j without touching the database',
      async (raw) => {
        await expect(service.rotate(raw, NOW)).resolves.toEqual({
          status: 'invalid',
        });
        expect(prisma.$transaction).not.toHaveBeenCalled();
      },
    );

    it('propagates database errors so the transaction rolls back', async () => {
      const failure = new Error('connection lost');
      tx.session.updateMany.mockRejectedValue(failure);

      await expect(service.rotate(RAW, NOW)).rejects.toBe(failure);
    });
  });

  describe('revoke', () => {
    it('revokes the live session matching the current secret', async () => {
      prisma.session.updateMany.mockResolvedValue({ count: 1 });

      await expect(service.revoke(RAW, NOW)).resolves.toBe(true);
      expect(prisma.session.updateMany).toHaveBeenCalledWith({
        where: {
          id: SESSION_ID,
          refreshTokenHash: hashSecureToken(SECRET),
          revokedAt: null,
        },
        data: { revokedAt: NOW },
      });
    });

    it('returns false when nothing matched (already revoked or stale)', async () => {
      prisma.session.updateMany.mockResolvedValue({ count: 0 });

      await expect(service.revoke(RAW, NOW)).resolves.toBe(false);
    });

    it('ignores a malformed token', async () => {
      await expect(service.revoke('garbage', NOW)).resolves.toBe(false);
      expect(prisma.session.updateMany).not.toHaveBeenCalled();
    });
  });
});
