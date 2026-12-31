import { Logger, UnauthorizedException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { hash, needsRehash, verify } from 'argon2';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  AuthService,
  INVALID_CREDENTIALS,
  INVALID_SESSION,
} from './auth.service.js';
import type { LoginDto } from './dto/login.dto.js';
import { EmailVerificationService } from './email-verification.service.js';
import { PasswordAttempts } from './password-attempts.js';
import { RegistrationNoticeService } from './registration-notice.service.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

vi.mock('argon2', () => ({
  argon2id: 2,
  hash: vi.fn(),
  verify: vi.fn(),
  needsRehash: vi.fn(),
}));

const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const SESSION_ID = '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a';
const ACCOUNT_ID = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
const STORED_HASH = '$argon2id$v=19$m=65536,t=3,p=4$c3RvcmVk$aGFzaA';
const DUMMY_HASH = '$argon2id$v=19$m=65536,t=3,p=4$ZHVtbXk$aGFzaA';
const REFRESH = {
  token: `${SESSION_ID}.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ`,
  sessionId: SESSION_ID,
  expiresAt: new Date('2026-12-29T10:00:00Z'),
};
const ACCESS = { accessToken: 'header.payload.signature', expiresIn: 900 };

const dto: LoginDto = {
  email: 'nimal@ceylora.example',
  password: 'Cinnamon#2026',
};
const metadata = { userAgent: 'Mozilla/5.0', ipAddress: '203.0.113.7' };

const customer = {
  id: USER_ID,
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  isActive: true,
  isEmailVerified: true,
  roles: [{ role: { name: 'CUSTOMER' } }],
  accounts: [{ id: ACCOUNT_ID, passwordHash: STORED_HASH }],
};

describe('AuthService login, refresh and logout', () => {
  let service: AuthService;
  // The client inside the transaction that starts the session.
  const tx = { $queryRaw: vi.fn(), user: { findFirst: vi.fn() } };
  const prisma = {
    user: { findUnique: vi.fn() },
    authAccount: { updateMany: vi.fn() },
    $transaction: vi.fn((run: (client: typeof tx) => unknown) => run(tx)),
  };
  const sessions = { create: vi.fn(), rotate: vi.fn(), revoke: vi.fn() };
  const tokens = { signAccessToken: vi.fn() };

  beforeEach(async () => {
    vi.clearAllMocks();
    prisma.user.findUnique.mockResolvedValue(customer);
    tx.user.findFirst.mockResolvedValue({ id: USER_ID });
    vi.mocked(verify).mockResolvedValue(true);
    vi.mocked(needsRehash).mockReturnValue(false);
    vi.mocked(hash).mockResolvedValue(DUMMY_HASH);
    sessions.create.mockResolvedValue(REFRESH);
    tokens.signAccessToken.mockResolvedValue(ACCESS);

    const moduleRef = await Test.createTestingModule({
      providers: [
        AuthService,
        PasswordAttempts,
        { provide: PrismaService, useValue: prisma },
        { provide: EmailVerificationService, useValue: {} },
        { provide: RegistrationNoticeService, useValue: {} },
        { provide: SessionService, useValue: sessions },
        { provide: TokenService, useValue: tokens },
      ],
    }).compile();

    service = moduleRef.get(AuthService);
  });

  /** The error a login attempt fails with. */
  const loginError = async (): Promise<unknown> =>
    service.login(dto, metadata).then(
      () => undefined,
      (error: unknown) => error,
    );

  const expectInvalidCredentials = async () => {
    const error = await loginError();
    expect(error).toBeInstanceOf(UnauthorizedException);
    expect((error as UnauthorizedException).message).toBe(INVALID_CREDENTIALS);
    expect(sessions.create).not.toHaveBeenCalled();
  };

  describe('login: success', () => {
    it('looks the user up by the normalized email, with their EMAIL account only', async () => {
      await service.login(dto, metadata);

      const args = prisma.user.findUnique.mock.calls[0][0];
      expect(args.where).toEqual({ email: 'nimal@ceylora.example' });
      expect(args.select.accounts).toEqual({
        where: { provider: 'EMAIL' },
        select: { id: true, passwordHash: true },
      });
    });

    it('verifies the password against the stored Argon2id hash', async () => {
      await service.login(dto, metadata);

      expect(verify).toHaveBeenCalledWith(STORED_HASH, dto.password);
    });

    it('starts a session with the request metadata and signs an access token for it', async () => {
      await service.login(dto, metadata);

      expect(sessions.create).toHaveBeenCalledWith(
        USER_ID,
        metadata,
        expect.any(Date),
        tx,
      );
      expect(tokens.signAccessToken).toHaveBeenCalledWith({
        sub: USER_ID,
        sid: SESSION_ID,
        role: 'CUSTOMER',
      });
    });

    it('returns the access token and safe user data, with the refresh token kept separate', async () => {
      const result = await service.login(dto, metadata);

      expect(result.body).toEqual({
        accessToken: ACCESS.accessToken,
        tokenType: 'Bearer',
        expiresIn: 900,
        user: {
          id: USER_ID,
          firstName: 'Nimal',
          lastName: 'Perera',
          email: 'nimal@ceylora.example',
          role: 'CUSTOMER',
        },
      });
      expect(result.refresh).toBe(REFRESH);
      const body = JSON.stringify(result.body);
      expect(body).not.toContain(STORED_HASH);
      expect(body).not.toContain(REFRESH.token);
      expect(body).not.toContain(dto.password);
    });

    it('does not rehash a current hash', async () => {
      await service.login(dto, metadata);

      expect(prisma.authAccount.updateMany).not.toHaveBeenCalled();
    });

    it('locks the user, then checks the password is still the one verified', async () => {
      await service.login(dto, metadata);

      expect(tx.user.findFirst).toHaveBeenCalledWith({
        where: {
          id: USER_ID,
          isActive: true,
          accounts: { some: { id: ACCOUNT_ID, passwordHash: STORED_HASH } },
        },
        select: { id: true },
      });
      const [lock, check, create] = [
        tx.$queryRaw,
        tx.user.findFirst,
        sessions.create,
      ].map((mock) => mock.mock.invocationCallOrder[0]);
      expect(lock).toBeLessThan(check);
      expect(check).toBeLessThan(create);
    });

    it('starts no session if the account changed while logging in', async () => {
      tx.user.findFirst.mockResolvedValue(null);

      await expectInvalidCredentials();
    });

    it('upgrades an outdated hash after a successful login, unless it changed', async () => {
      vi.mocked(needsRehash).mockReturnValue(true);
      vi.mocked(hash).mockResolvedValue('$argon2id$new');

      await service.login(dto, metadata);

      expect(prisma.authAccount.updateMany).toHaveBeenCalledWith({
        where: { id: ACCOUNT_ID, passwordHash: STORED_HASH },
        data: { passwordHash: '$argon2id$new' },
      });
    });

    it('still logs in if the hash upgrade fails', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      vi.mocked(needsRehash).mockReturnValue(true);
      prisma.authAccount.updateMany.mockRejectedValue(new Error('db down'));

      await expect(service.login(dto, metadata)).resolves.toBeDefined();
      expect(String(logError.mock.calls[0][0])).not.toContain(dto.password);
      logError.mockRestore();
    });
  });

  describe('login: invalid credentials', () => {
    it('rejects a wrong password', async () => {
      vi.mocked(verify).mockResolvedValue(false);

      await expectInvalidCredentials();
    });

    it('rejects an unknown email after still running one Argon2 verification', async () => {
      prisma.user.findUnique.mockResolvedValue(null);

      await expectInvalidCredentials();
      expect(verify).toHaveBeenCalledTimes(1);
      expect(verify).toHaveBeenCalledWith(DUMMY_HASH, dto.password);
    });

    it('rejects a user without an EMAIL account (e.g. Google only)', async () => {
      prisma.user.findUnique.mockResolvedValue({ ...customer, accounts: [] });

      await expectInvalidCredentials();
      expect(verify).toHaveBeenCalledWith(DUMMY_HASH, dto.password);
    });

    it('rejects even if the dummy verification were to match', async () => {
      prisma.user.findUnique.mockResolvedValue(null);
      vi.mocked(verify).mockResolvedValue(true);

      await expectInvalidCredentials();
    });

    it('computes the dummy hash once and reuses it', async () => {
      prisma.user.findUnique.mockResolvedValue(null);

      await loginError();
      await loginError();

      expect(hash).toHaveBeenCalledTimes(1);
    });

    it('fails closed on a malformed stored hash', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      vi.mocked(verify).mockRejectedValue(new Error('invalid hash'));

      await expectInvalidCredentials();
      expect(String(logError.mock.calls[0][0])).not.toContain(STORED_HASH);
      logError.mockRestore();
    });

    it('gives a wrong password and an unknown email identical errors', async () => {
      vi.mocked(verify).mockResolvedValue(false);
      const wrongPassword = (await loginError()) as UnauthorizedException;
      prisma.user.findUnique.mockResolvedValue(null);
      const unknownEmail = (await loginError()) as UnauthorizedException;

      expect(unknownEmail.getStatus()).toBe(wrongPassword.getStatus());
      expect(unknownEmail.getResponse()).toEqual(wrongPassword.getResponse());
    });
  });

  describe('login: account state (only after a correct password)', () => {
    it('rejects a disabled account with the generic 401', async () => {
      prisma.user.findUnique.mockResolvedValue({
        ...customer,
        isActive: false,
      });

      await expectInvalidCredentials();
    });

    it.each(['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'])(
      'rejects a %s with the generic 401',
      async (name) => {
        prisma.user.findUnique.mockResolvedValue({
          ...customer,
          roles: [{ role: { name } }],
        });

        await expectInvalidCredentials();
      },
    );

    it('rejects an unverified email exactly like a wrong password', async () => {
      prisma.user.findUnique.mockResolvedValue({
        ...customer,
        isEmailVerified: false,
      });
      const unverified = await loginError();

      prisma.user.findUnique.mockResolvedValue(customer);
      vi.mocked(verify).mockResolvedValue(false);
      const wrongPassword = await loginError();

      expect(unverified).toBeInstanceOf(UnauthorizedException);
      expect((unverified as UnauthorizedException).getResponse()).toEqual(
        (wrongPassword as UnauthorizedException).getResponse(),
      );
      expect(sessions.create).not.toHaveBeenCalled();
    });

    it('does not reveal an unverified account to a wrong password', async () => {
      prisma.user.findUnique.mockResolvedValue({
        ...customer,
        isEmailVerified: false,
      });
      vi.mocked(verify).mockResolvedValue(false);

      await expectInvalidCredentials();
    });
  });

  describe('refresh', () => {
    it('rotates the session and signs a new access token', async () => {
      sessions.rotate.mockResolvedValue({
        status: 'rotated',
        refresh: REFRESH,
        userId: USER_ID,
        role: 'CUSTOMER',
      });

      const result = await service.refresh('old.token');

      expect(sessions.rotate).toHaveBeenCalledWith('old.token');
      expect(tokens.signAccessToken).toHaveBeenCalledWith({
        sub: USER_ID,
        sid: SESSION_ID,
        role: 'CUSTOMER',
      });
      expect(result).toEqual({
        body: {
          accessToken: ACCESS.accessToken,
          tokenType: 'Bearer',
          expiresIn: 900,
        },
        refresh: REFRESH,
      });
    });

    it.each(['invalid', 'reused', 'ineligible'])(
      'rejects a %s token with one generic 401',
      async (status) => {
        sessions.rotate.mockResolvedValue({ status });

        await expect(service.refresh('old.token')).rejects.toThrow(
          new UnauthorizedException(INVALID_SESSION),
        );
        expect(tokens.signAccessToken).not.toHaveBeenCalled();
      },
    );
  });

  describe('logout', () => {
    it('revokes the session behind the refresh token', async () => {
      sessions.revoke.mockResolvedValue(true);

      await service.logout('session.token');

      expect(sessions.revoke).toHaveBeenCalledWith('session.token');
    });

    it('succeeds quietly when nothing was revoked', async () => {
      sessions.revoke.mockResolvedValue(false);

      await expect(service.logout('stale.token')).resolves.toBeUndefined();
    });
  });
});
