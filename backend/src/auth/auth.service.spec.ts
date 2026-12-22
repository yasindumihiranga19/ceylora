import {
  ConflictException,
  InternalServerErrorException,
  Logger,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { argon2id, hash } from 'argon2';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuthService } from './auth.service.js';
import type { RegisterDto } from './dto/register.dto.js';
import { EmailVerificationService } from './email-verification.service.js';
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
const CREATED_AT = new Date('2026-12-22T10:00:00Z');
const VERIFICATION_TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

const dto: RegisterDto = {
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  password: 'Cinnamon#2026',
  phoneNumber: '+94771234567',
};

const createdUser = {
  id: USER_ID,
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  phoneNumber: '+94771234567',
  isEmailVerified: false,
  createdAt: CREATED_AT,
};

const uniqueViolation = () =>
  new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
    code: 'P2002',
    clientVersion: '7.10.1',
  });

describe('AuthService.register', () => {
  let service: AuthService;
  // The transaction client handed to the $transaction callback.
  const tx = {
    role: { findUnique: vi.fn() },
    user: { create: vi.fn() },
    authAccount: { create: vi.fn() },
    userRole: { create: vi.fn() },
  };
  // Records the order of the commit and the email send.
  let events: string[];
  const prisma = {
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

  beforeEach(async () => {
    vi.clearAllMocks();
    events = [];
    vi.mocked(hash).mockResolvedValue(PASSWORD_HASH);
    tx.role.findUnique.mockResolvedValue({ id: ROLE_ID });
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
        { provide: PrismaService, useValue: prisma },
        { provide: EmailVerificationService, useValue: emailVerification },
        // Login collaborators: unused by registration.
        { provide: SessionService, useValue: {} },
        { provide: TokenService, useValue: {} },
      ],
    }).compile();

    service = moduleRef.get(AuthService);
  });

  describe('successful registration', () => {
    it('hashes the password with Argon2id', async () => {
      await service.register(dto);

      expect(hash).toHaveBeenCalledWith(dto.password, { type: argon2id });
    });

    it('hashes before the transaction starts', async () => {
      await service.register(dto);

      expect(vi.mocked(hash).mock.invocationCallOrder[0]).toBeLessThan(
        prisma.$transaction.mock.invocationCallOrder[0],
      );
    });

    it('runs every write in a single transaction', async () => {
      await service.register(dto);

      expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    });

    it('looks up the CUSTOMER role by name', async () => {
      await service.register(dto);

      expect(tx.role.findUnique).toHaveBeenCalledWith({
        where: { name: 'CUSTOMER' },
        select: { id: true },
      });
    });

    it('creates the user from the validated DTO, selecting only safe fields', async () => {
      await service.register(dto);

      const args = tx.user.create.mock.calls[0][0];
      expect(args.data).toEqual({
        firstName: 'Nimal',
        lastName: 'Perera',
        email: 'nimal@ceylora.example',
        phoneNumber: '+94771234567',
      });
      expect(args.data).not.toHaveProperty('password');
      expect(Object.keys(args.select)).not.toContain('isActive');
    });

    it("creates an EMAIL account keyed by the user's id, storing only the hash", async () => {
      await service.register(dto);

      expect(tx.authAccount.create).toHaveBeenCalledWith({
        data: {
          userId: USER_ID,
          provider: 'EMAIL',
          providerAccountId: USER_ID,
          passwordHash: PASSWORD_HASH,
        },
      });
    });

    it('assigns the CUSTOMER role', async () => {
      await service.register(dto);

      expect(tx.userRole.create).toHaveBeenCalledWith({
        data: { userId: USER_ID, roleId: ROLE_ID },
      });
    });

    it('returns safe user information only', async () => {
      const result = await service.register(dto);

      expect(result).toEqual({ ...createdUser, role: 'CUSTOMER' });
      expect(JSON.stringify(result)).not.toContain(PASSWORD_HASH);
      expect(JSON.stringify(result)).not.toContain(dto.password);
      expect(JSON.stringify(result)).not.toContain(VERIFICATION_TOKEN);
    });

    it('passes absent optional fields through as undefined', async () => {
      // registerSchema outputs blank or missing optional fields as undefined.
      await service.register({
        ...dto,
        lastName: undefined,
        phoneNumber: undefined,
      });

      const { data } = tx.user.create.mock.calls[0][0];
      expect(data.lastName).toBeUndefined();
      expect(data.phoneNumber).toBeUndefined();
    });
  });

  describe('email verification', () => {
    it('issues the first token inside the registration transaction', async () => {
      await service.register(dto);

      expect(emailVerification.issueToken).toHaveBeenCalledWith(tx, USER_ID);
      expect(
        emailVerification.issueToken.mock.invocationCallOrder[0],
      ).toBeGreaterThan(tx.userRole.create.mock.invocationCallOrder[0]);
    });

    it('sends the verification email only after the transaction commits', async () => {
      await service.register(dto);

      expect(emailVerification.sendVerificationEmail).toHaveBeenCalledWith(
        { ...createdUser, role: 'CUSTOMER' },
        VERIFICATION_TOKEN,
      );
      expect(events).toEqual(['commit', 'send']);
    });

    it('rolls back registration if the token cannot be issued', async () => {
      const failure = new Error('token insert failed');
      emailVerification.issueToken.mockRejectedValue(failure);

      await expect(service.register(dto)).rejects.toBe(failure);
      expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
    });

    it.each([
      [
        'a duplicate email',
        () => tx.user.create.mockRejectedValue(uniqueViolation()),
      ],
      [
        'a missing CUSTOMER role',
        () => tx.role.findUnique.mockResolvedValue(null),
      ],
      [
        'a failed role assignment',
        () => tx.userRole.create.mockRejectedValue(new Error('failed')),
      ],
    ])('sends no email after %s', async (_case, arrange) => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      arrange();

      await expect(service.register(dto)).rejects.toThrow();
      expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
      expect(events).not.toContain('commit');
      logError.mockRestore();
    });
  });

  describe('duplicate email', () => {
    it('throws a ConflictException without database details', async () => {
      tx.user.create.mockRejectedValue(uniqueViolation());

      const error: unknown = await service.register(dto).catch((e) => e);

      expect(error).toBeInstanceOf(ConflictException);
      expect((error as ConflictException).message).toBe(
        'An account with this email already exists',
      );
      expect(
        JSON.stringify((error as ConflictException).getResponse()),
      ).not.toMatch(/P2002|constraint|users_email/i);
    });

    it('creates no account or role once the user insert fails', async () => {
      tx.user.create.mockRejectedValue(uniqueViolation());

      await expect(service.register(dto)).rejects.toThrow(ConflictException);
      expect(tx.authAccount.create).not.toHaveBeenCalled();
      expect(tx.userRole.create).not.toHaveBeenCalled();
    });
  });

  describe('failures roll back the transaction', () => {
    // Prisma rolls back an interactive transaction when its callback throws,
    // so each failure must propagate out of the callback.
    it('fails with a generic error when the CUSTOMER role is missing', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      tx.role.findUnique.mockResolvedValue(null);

      await expect(service.register(dto)).rejects.toThrow(
        InternalServerErrorException,
      );
      expect(tx.user.create).not.toHaveBeenCalled();
      expect(logError).toHaveBeenCalledWith(
        'CUSTOMER role is missing from the roles table',
      );
    });

    it('propagates an auth account failure', async () => {
      const failure = new Error('auth account insert failed');
      tx.authAccount.create.mockRejectedValue(failure);

      await expect(service.register(dto)).rejects.toBe(failure);
      expect(tx.userRole.create).not.toHaveBeenCalled();
    });

    it('propagates a role assignment failure', async () => {
      const failure = new Error('role assignment failed');
      tx.userRole.create.mockRejectedValue(failure);

      await expect(service.register(dto)).rejects.toBe(failure);
    });

    it('does not treat other Prisma errors as a duplicate email', async () => {
      const failure = new Prisma.PrismaClientKnownRequestError(
        'Foreign key constraint failed',
        { code: 'P2003', clientVersion: '7.10.1' },
      );
      tx.userRole.create.mockRejectedValue(failure);

      await expect(service.register(dto)).rejects.toBe(failure);
    });
  });

  it('touches the database not at all when hashing fails', async () => {
    vi.mocked(hash).mockRejectedValue(new Error('hashing failed'));

    await expect(service.register(dto)).rejects.toThrow('hashing failed');
    expect(prisma.$transaction).not.toHaveBeenCalled();
    expect(emailVerification.sendVerificationEmail).not.toHaveBeenCalled();
  });
});
