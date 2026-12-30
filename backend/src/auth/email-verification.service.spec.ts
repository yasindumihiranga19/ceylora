import { BadRequestException, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  EMAIL_VERIFICATION_TTL_MS,
  EmailVerificationService,
  INVALID_VERIFICATION_LINK,
  RESEND_COOLDOWN_MS,
} from './email-verification.service.js';
import { hashSecureToken, SECURE_TOKEN_PATTERN } from './secure-token.js';

const NOW = new Date('2026-12-22T10:00:00.000Z');
const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const TOKEN_ID = '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a';
const PAGE_URL = 'http://localhost:5173/verify-email';
const RAW_TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

const recipient = {
  id: USER_ID,
  email: 'nimal@ceylora.example',
  firstName: 'Nimal',
};

describe('EmailVerificationService', () => {
  let service: EmailVerificationService;
  // Records the order of commits and sends across the mocks.
  let events: string[];

  const tx = {
    $queryRaw: vi.fn(),
    user: { update: vi.fn() },
    emailVerificationToken: {
      create: vi.fn(),
      findFirst: vi.fn(),
      findUnique: vi.fn(),
      updateMany: vi.fn(),
    },
  };
  const prisma = {
    user: { findUnique: vi.fn() },
    $transaction: vi.fn(async (callback: (client: typeof tx) => unknown) => {
      const result = await callback(tx);
      events.push('commit');
      return result;
    }),
  };
  const mailer = { sendEmailVerification: vi.fn() };
  const config = { get: vi.fn(() => PAGE_URL) };

  beforeEach(async () => {
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);
    events = [];
    mailer.sendEmailVerification.mockImplementation(() => {
      events.push('send');
      return Promise.resolve();
    });
    tx.emailVerificationToken.updateMany.mockResolvedValue({ count: 1 });
    tx.emailVerificationToken.create.mockResolvedValue({});
    tx.user.update.mockResolvedValue({});

    const moduleRef = await Test.createTestingModule({
      providers: [
        EmailVerificationService,
        { provide: PrismaService, useValue: prisma },
        { provide: Mailer, useValue: mailer },
        { provide: ConfigService, useValue: config },
      ],
    }).compile();

    service = moduleRef.get(EmailVerificationService);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('issueToken', () => {
    const issue = () =>
      service.issueToken(tx as never, USER_ID, new Date(NOW.getTime()));

    it('invalidates earlier unused tokens before creating a new one', async () => {
      await issue();

      expect(tx.emailVerificationToken.updateMany).toHaveBeenCalledWith({
        where: { userId: USER_ID, usedAt: null },
        data: { usedAt: NOW },
      });
      expect(
        tx.emailVerificationToken.updateMany.mock.invocationCallOrder[0],
      ).toBeLessThan(
        tx.emailVerificationToken.create.mock.invocationCallOrder[0],
      );
    });

    it('stores only the SHA-256 hash, with a 24 hour expiry', async () => {
      const token = await issue();

      expect(tx.emailVerificationToken.create).toHaveBeenCalledWith({
        data: {
          userId: USER_ID,
          tokenHash: hashSecureToken(token),
          expiresAt: new Date(NOW.getTime() + EMAIL_VERIFICATION_TTL_MS),
        },
      });
      expect(EMAIL_VERIFICATION_TTL_MS).toBe(24 * 60 * 60 * 1000);
      expect(
        JSON.stringify(tx.emailVerificationToken.create.mock.calls),
      ).not.toContain(token);
    });

    it('returns a fresh raw token each time', async () => {
      const first = await issue();
      const second = await issue();

      expect(first).toMatch(SECURE_TOKEN_PATTERN);
      expect(second).toMatch(SECURE_TOKEN_PATTERN);
      expect(first).not.toBe(second);
    });
  });

  describe('sendVerificationEmail', () => {
    it('emails a link with the token in the URL fragment', async () => {
      await service.sendVerificationEmail(recipient, RAW_TOKEN);

      expect(mailer.sendEmailVerification).toHaveBeenCalledWith({
        to: 'nimal@ceylora.example',
        firstName: 'Nimal',
        verificationUrl: `${PAGE_URL}#token=${RAW_TOKEN}`,
      });
    });

    it('keeps an existing query string in the page URL', async () => {
      const withQuery = new EmailVerificationService(
        prisma as never,
        mailer as never,
        { get: () => 'https://ceylora.example/verify?lang=si' } as never,
      );

      await withQuery.sendVerificationEmail(recipient, RAW_TOKEN);

      expect(
        mailer.sendEmailVerification.mock.calls[0][0].verificationUrl,
      ).toBe(`https://ceylora.example/verify?lang=si#token=${RAW_TOKEN}`);
    });

    it('logs a mailer failure without the token or link, and does not throw', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      mailer.sendEmailVerification.mockRejectedValue(
        new TypeError(`rejected: ${PAGE_URL}#token=${RAW_TOKEN}`),
      );

      await expect(
        service.sendVerificationEmail(recipient, RAW_TOKEN),
      ).resolves.toBeUndefined();

      const logged = String(logError.mock.calls[0][0]);
      expect(logged).toContain(USER_ID);
      expect(logged).toContain('TypeError');
      expect(logged).not.toContain(RAW_TOKEN);
      expect(logged).not.toContain(PAGE_URL);
      logError.mockRestore();
    });
  });

  describe('verify', () => {
    const storedToken = {
      id: TOKEN_ID,
      userId: USER_ID,
      user: { isActive: true },
    };

    beforeEach(() => {
      tx.emailVerificationToken.findUnique.mockResolvedValue(storedToken);
    });

    it('looks the token up by its hash, never by the raw value', async () => {
      await service.verify(RAW_TOKEN);

      expect(tx.emailVerificationToken.findUnique).toHaveBeenCalledWith({
        where: { tokenHash: hashSecureToken(RAW_TOKEN) },
        select: {
          id: true,
          userId: true,
          user: { select: { isActive: true } },
        },
      });
      expect(
        JSON.stringify(tx.emailVerificationToken.findUnique.mock.calls),
      ).not.toContain(RAW_TOKEN);
    });

    it('consumes the token with one conditional update (unused and unexpired)', async () => {
      await service.verify(RAW_TOKEN);

      expect(tx.emailVerificationToken.updateMany).toHaveBeenNthCalledWith(1, {
        where: { id: TOKEN_ID, usedAt: null, expiresAt: { gt: NOW } },
        data: { usedAt: NOW },
      });
    });

    it('marks the email verified and invalidates the other open tokens', async () => {
      await service.verify(RAW_TOKEN);

      expect(tx.user.update).toHaveBeenCalledWith({
        where: { id: USER_ID },
        data: { isEmailVerified: true },
      });
      expect(tx.emailVerificationToken.updateMany).toHaveBeenNthCalledWith(2, {
        where: { userId: USER_ID, usedAt: null },
        data: { usedAt: NOW },
      });
    });

    it('does all of it in a single transaction', async () => {
      await service.verify(RAW_TOKEN);

      expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    });

    it('rejects an unknown token without writing anything', async () => {
      tx.emailVerificationToken.findUnique.mockResolvedValue(null);

      await expect(service.verify(RAW_TOKEN)).rejects.toThrow(
        new BadRequestException(INVALID_VERIFICATION_LINK),
      );
      expect(tx.emailVerificationToken.updateMany).not.toHaveBeenCalled();
      expect(tx.user.update).not.toHaveBeenCalled();
    });

    it('rejects a token belonging to an inactive user without writing anything', async () => {
      tx.emailVerificationToken.findUnique.mockResolvedValue({
        ...storedToken,
        user: { isActive: false },
      });

      await expect(service.verify(RAW_TOKEN)).rejects.toThrow(
        INVALID_VERIFICATION_LINK,
      );
      expect(tx.emailVerificationToken.updateMany).not.toHaveBeenCalled();
      expect(tx.user.update).not.toHaveBeenCalled();
    });

    it('rejects a used, expired or concurrently consumed token', async () => {
      // The conditional update matched no row.
      tx.emailVerificationToken.updateMany.mockResolvedValue({ count: 0 });

      await expect(service.verify(RAW_TOKEN)).rejects.toThrow(
        new BadRequestException(INVALID_VERIFICATION_LINK),
      );
      expect(tx.user.update).not.toHaveBeenCalled();
      expect(tx.emailVerificationToken.updateMany).toHaveBeenCalledTimes(1);
    });

    it('lets only the first of two uses succeed', async () => {
      tx.emailVerificationToken.updateMany
        .mockResolvedValueOnce({ count: 1 }) // first use: consume
        .mockResolvedValueOnce({ count: 0 }) // first use: other tokens
        .mockResolvedValueOnce({ count: 0 }); // second use: already used

      await expect(service.verify(RAW_TOKEN)).resolves.toBeUndefined();
      await expect(service.verify(RAW_TOKEN)).rejects.toThrow(
        INVALID_VERIFICATION_LINK,
      );
      expect(tx.user.update).toHaveBeenCalledTimes(1);
    });

    it('propagates database failures so the transaction rolls back', async () => {
      const failure = new Error('connection lost');
      tx.user.update.mockRejectedValue(failure);

      await expect(service.verify(RAW_TOKEN)).rejects.toBe(failure);
    });
  });

  describe('resend', () => {
    const eligibleUser = {
      ...recipient,
      isActive: true,
      isEmailVerified: false,
      accounts: [{ id: 'account-id' }],
    };

    beforeEach(() => {
      prisma.user.findUnique.mockResolvedValue(eligibleUser);
      tx.emailVerificationToken.findFirst.mockResolvedValue(null);
    });

    it('looks the user up by the normalized email with only needed fields', async () => {
      await service.resend('nimal@ceylora.example');

      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { email: 'nimal@ceylora.example' },
        select: {
          id: true,
          email: true,
          firstName: true,
          isActive: true,
          isEmailVerified: true,
          accounts: { where: { provider: 'EMAIL' }, select: { id: true } },
        },
      });
    });

    it.each([
      ['an unknown email', null],
      ['an already verified user', { ...eligibleUser, isEmailVerified: true }],
      ['an inactive user', { ...eligibleUser, isActive: false }],
      ['a user without an EMAIL account', { ...eligibleUser, accounts: [] }],
    ])('does nothing for %s', async (_case, user) => {
      prisma.user.findUnique.mockResolvedValue(user);

      await expect(
        service.resend('nimal@ceylora.example'),
      ).resolves.toBeUndefined();
      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('locks the user row before checking the cooldown', async () => {
      await service.resend('nimal@ceylora.example');

      expect(tx.$queryRaw).toHaveBeenCalledTimes(1);
      expect(tx.$queryRaw.mock.invocationCallOrder[0]).toBeLessThan(
        tx.emailVerificationToken.findFirst.mock.invocationCallOrder[0],
      );
      const [sql, userId] = tx.$queryRaw.mock.calls[0] as [
        TemplateStringsArray,
        string,
      ];
      expect(sql.join('?')).toContain('FOR UPDATE');
      expect(userId).toBe(USER_ID);
    });

    it('checks for a token issued in the last 60 seconds', async () => {
      await service.resend('nimal@ceylora.example');

      expect(RESEND_COOLDOWN_MS).toBe(60 * 1000);
      expect(tx.emailVerificationToken.findFirst).toHaveBeenCalledWith({
        where: {
          userId: USER_ID,
          createdAt: { gt: new Date(NOW.getTime() - RESEND_COOLDOWN_MS) },
        },
        select: { id: true },
      });
    });

    it('issues a new token and emails it after the transaction commits', async () => {
      await service.resend('nimal@ceylora.example');

      const { tokenHash } = tx.emailVerificationToken.create.mock.calls[0][0]
        .data as { tokenHash: string };
      const { verificationUrl } = mailer.sendEmailVerification.mock
        .calls[0][0] as { verificationUrl: string };
      const sentToken = new URL(verificationUrl).hash.slice('#token='.length);

      expect(hashSecureToken(sentToken)).toBe(tokenHash);
      expect(events).toEqual(['commit', 'send']);
    });

    it('sends nothing during the cooldown', async () => {
      tx.emailVerificationToken.findFirst.mockResolvedValue({ id: TOKEN_ID });

      await service.resend('nimal@ceylora.example');

      expect(tx.emailVerificationToken.create).not.toHaveBeenCalled();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('sends nothing if the transaction fails', async () => {
      tx.emailVerificationToken.create.mockRejectedValue(new Error('db down'));

      await expect(service.resend('nimal@ceylora.example')).rejects.toThrow(
        'db down',
      );
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('does not throw when the mailer fails', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      mailer.sendEmailVerification.mockRejectedValue(new Error('smtp down'));

      await expect(
        service.resend('nimal@ceylora.example'),
      ).resolves.toBeUndefined();
      logError.mockRestore();
    });
  });
});
