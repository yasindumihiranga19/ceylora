import { InternalServerErrorException, Logger } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { argon2id, hash } from 'argon2';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuthService } from './auth.service.js';
import type { RegisterDto } from './dto/register.dto.js';
import { EmailVerificationService } from './email-verification.service.js';
import { PasswordAttempts } from './password-attempts.js';
import { RegistrationNoticeService } from './registration-notice.service.js';
import { SECURE_TOKEN_PATTERN } from './secure-token.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

vi.mock('argon2', () => ({
  argon2id: 2,
  hash: vi.fn(),
  verify: vi.fn(),
  needsRehash: vi.fn(),
}));

const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const ROLE_ID = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
const PASSWORD_HASH = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA';
const VERIFICATION_TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

const dto: RegisterDto = {
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  phoneNumber: '+94771234567',
};

const createdUser = {
  id: USER_ID,
  email: 'nimal@ceylora.example',
};
const origin = { ipAddress: '203.0.113.7', userAgent: 'Mozilla/5.0' };

const uniqueViolation = () =>
  new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
    code: 'P2002',
    clientVersion: '7.10.1',
  });

describe('AuthService.register', () => {
  let service: AuthService;
  /** Registers, then lets the work that follows the response finish. */
  const register = async () => {
    await service.register(dto, origin);
    await new Promise(setImmediate);
  };
  // The transaction client handed to the $transaction callback.
  const tx = {
    user: { create: vi.fn() },
    authAccount: { create: vi.fn() },
    userRole: { create: vi.fn() },
  };
  // Records the order of the commit and the email send.
  let events: string[];
  const prisma = {
    role: { findUnique: vi.fn() },
    user: { findUnique: vi.fn() },
    $transaction: vi.fn(async (callback: (client: typeof tx) => unknown) => {
      const result = await callback(tx);
      events.push('commit');
      return result;
    }),
  };
  const emailVerification = {
    issueToken: vi.fn(),
    sendVerificationEmail: vi.fn(),
  };

  const notice = { notify: vi.fn() };

  beforeEach(async () => {
    vi.clearAllMocks();
    events = [];
    vi.mocked(hash).mockResolvedValue(PASSWORD_HASH);
    prisma.role.findUnique.mockResolvedValue({ id: ROLE_ID });
    prisma.user.findUnique.mockResolvedValue(null);
    tx.user.create.mockResolvedValue(createdUser);
    tx.authAccount.create.mockResolvedValue({});
    tx.userRole.create.mockResolvedValue({});
    emailVerification.issueToken.mockResolvedValue(VERIFICATION_TOKEN);
    emailVerification.sendVerificationEmail.mockImplementation(() => {
      events.push('send');
      return Promise.resolve();
    });

    const moduleRef = await Test.createTestingModule({
      providers: [
        AuthService,
        PasswordAttempts,
        { provide: PrismaService, useValue: prisma },
        { provide: EmailVerificationService, useValue: emailVerification },
        { provide: RegistrationNoticeService, useValue: notice },
        // Login collaborators: unused by registration.
        { provide: SessionService, useValue: {} },
        { provide: TokenService, useValue: {} },
      ],
    }).compile();

    service = moduleRef.get(AuthService);
  });

  describe('the answer', () => {
    it.each([
      ['a new address', null],
      ['a taken address', { id: USER_ID }],
    ])('does the same two lookups for %s', async (_case, existing) => {
      prisma.user.findUnique.mockResolvedValue(existing);

      await expect(service.register(dto, origin)).resolves.toBeUndefined();

      expect(prisma.role.findUnique).toHaveBeenCalledWith({
        where: { name: 'CUSTOMER' },
        select: { id: true },
      });
      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { email: dto.email },
        select: { id: true },
      });
    });

    it('does not wait for the password hash or the writes', async () => {
      vi.mocked(hash).mockReturnValue(new Promise(() => undefined));

      await expect(service.register(dto, origin)).resolves.toBeUndefined();
      expect(prisma.$transaction).not.toHaveBeenCalled();
    });

    it('fails with a generic error when the CUSTOMER role is missing', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      prisma.role.findUnique.mockResolvedValue(null);

      await expect(service.register(dto, origin)).rejects.toThrow(
        InternalServerErrorException,
      );
      expect(prisma.user.findUnique).not.toHaveBeenCalled();
      logError.mockRestore();
    });
  });

  describe('a new address', () => {
    it('stores the Argon2id hash of a random secret, never a chosen password', async () => {
      await register();
      await register();

      const secrets = vi.mocked(hash).mock.calls.map(([secret]) => secret);
      expect(secrets).toHaveLength(2);
      expect(secrets[0]).toMatch(SECURE_TOKEN_PATTERN);
      expect(secrets[1]).not.toBe(secrets[0]);
      expect(vi.mocked(hash).mock.calls[0][1]).toEqual({ type: argon2id });
      expect(tx.authAccount.create).toHaveBeenCalledWith({
        data: {
          userId: USER_ID,
          provider: 'EMAIL',
          providerAccountId: USER_ID,
          passwordHash: PASSWORD_HASH,
        },
      });
    });

    it('creates the unverified user and its CUSTOMER role in one transaction', async () => {
      await register();

      expect(prisma.$transaction).toHaveBeenCalledTimes(1);
      expect(tx.user.create.mock.calls[0][0].data).toEqual({
        firstName: 'Nimal',
        lastName: 'Perera',
        email: 'nimal@ceylora.example',
        phoneNumber: '+94771234567',
      });
      expect(tx.userRole.create).toHaveBeenCalledWith({
        data: { userId: USER_ID, roleId: ROLE_ID },
      });
    });

    it('sends the verification link only after the commit, and no notice', async () => {
      await register();

      expect(emailVerification.issueToken).toHaveBeenCalledWith(tx, USER_ID);
      expect(emailVerification.sendVerificationEmail).toHaveBeenCalledWith(
        createdUser,
        VERIFICATION_TOKEN,
      );
      expect(events).toEqual(['commit', 'send']);
      expect(notice.notify).not.toHaveBeenCalled();
    });
  });

  describe('a taken address', () => {
    it('writes nothing and only asks for a notice', async () => {
      prisma.user.findUnique.mockResolvedValue({ id: USER_ID });

      await register();

      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(hash).not.toHaveBeenCalled();
      expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
      expect(notice.notify).toHaveBeenCalledWith(dto.email, origin);
    });

    it('is handled the same when another request took it meanwhile', async () => {
      tx.user.create.mockRejectedValue(uniqueViolation());

      await register();

      expect(tx.authAccount.create).not.toHaveBeenCalled();
      expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
      expect(notice.notify).toHaveBeenCalledWith(dto.email, origin);
    });
  });

  it.each([
    ['hashing', () => vi.mocked(hash).mockRejectedValue(new Error(dto.email))],
    [
      'the role assignment',
      () => tx.userRole.create.mockRejectedValue(new Error(dto.email)),
    ],
    [
      'the token',
      () =>
        emailVerification.issueToken.mockRejectedValue(new Error(dto.email)),
    ],
  ])(
    'sends no email and logs no address when %s fails after the answer',
    async (_case, fail) => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      fail();

      await register();

      expect(events).not.toContain('commit');
      expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
      expect(notice.notify).not.toHaveBeenCalled();
      expect(logError).toHaveBeenCalledTimes(1);
      expect(String(logError.mock.calls[0][0])).not.toContain('@');
      logError.mockRestore();
    },
  );
});
