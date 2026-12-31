import { BadRequestException, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { AuditService } from '../audit/audit.service.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { hashPassword } from './password.js';
import {
  EMAIL_VERIFICATION_TTL_MS,
  EmailVerificationService,
  INVALID_VERIFICATION_LINK,
  MAX_VERIFICATION_LINKS,
  RESEND_COOLDOWN_MS,
} from './email-verification.service.js';
import { hashSecureToken, SECURE_TOKEN_PATTERN } from './secure-token.js';

// Argon2 itself is covered by the e2e tests.
vi.mock('./password.js', () => ({
  hashPassword: vi.fn(() => Promise.resolve('new-hash')),
}));

const NOW = new Date('2026-12-22T10:00:00.000Z');
const USER_ID = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const PAGE_URL = 'http://localhost:5173/verify-email';
const RAW_TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

const PASSWORD = 'Cinnamon#2026';
const origin = { ipAddress: '203.0.113.7' };

const recipient = {
  id: USER_ID,
  email: 'nimal@ceylora.example',
};

describe('EmailVerificationService', () => {
  let service: EmailVerificationService;
  // Records the order of commits and sends across the mocks.
  let events: string[];

  const tx = {
    $queryRaw: vi.fn(),
    user: { update: vi.fn() },
    authAccount: { updateMany: vi.fn() },
    emailVerificationToken: {
      create: vi.fn(),
      findMany: vi.fn(),
      updateMany: vi.fn(),
    },
  };
  const prisma = {
    user: { findUnique: vi.fn() },
    emailVerificationToken: { findFirst: vi.fn(), updateMany: vi.fn() },
    $transaction: vi.fn(async (callback: (client: typeof tx) => unknown) => {
      const result = await callback(tx);
      events.push('commit');
      return result;
    }),
  };
  const mailer = { sendEmailVerification: vi.fn() };
  const audit = { record: vi.fn() };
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
        { provide: AuditService, useValue: audit },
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

    it('leaves earlier links working', async () => {
      await issue();

      expect(tx.emailVerificationToken.updateMany).not.toHaveBeenCalled();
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
        verificationUrl: `${PAGE_URL}#token=${RAW_TOKEN}`,
      });
    });

    it('keeps an existing query string in the page URL', async () => {
      const withQuery = new EmailVerificationService(
        prisma as never,
        mailer as never,
        audit as never,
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

    it('expires a link whose email failed, so it does not count', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      mailer.sendEmailVerification.mockRejectedValue(new Error('smtp down'));

      await service.sendVerificationEmail(recipient, RAW_TOKEN);

      expect(prisma.emailVerificationToken.updateMany).toHaveBeenCalledWith({
        where: { tokenHash: hashSecureToken(RAW_TOKEN) },
        data: { expiresAt: NOW },
      });
      logError.mockRestore();
    });

    it('does not throw if that link cannot be expired either', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      mailer.sendEmailVerification.mockRejectedValue(new Error('smtp down'));
      prisma.emailVerificationToken.updateMany.mockRejectedValueOnce(
        new Error('db down'),
      );

      await expect(
        service.sendVerificationEmail(recipient, RAW_TOKEN),
      ).resolves.toBeUndefined();
      expect(JSON.stringify(logError.mock.calls)).not.toContain(RAW_TOKEN);
      logError.mockRestore();
    });
  });

  describe('verify', () => {
    const verify = () =>
      service.verify({ token: RAW_TOKEN, password: PASSWORD }, origin);
    const usable = {
      tokenHash: hashSecureToken(RAW_TOKEN),
      usedAt: null,
      expiresAt: { gt: NOW },
      user: {
        isActive: true,
        isEmailVerified: false,
        roles: { some: { role: { name: 'CUSTOMER' } } },
        accounts: { some: { provider: 'EMAIL' } },
      },
    };

    beforeEach(() => {
      prisma.emailVerificationToken.findFirst.mockResolvedValue({
        userId: USER_ID,
        user: { email: recipient.email },
      });
      tx.authAccount.updateMany.mockResolvedValue({ count: 1 });
    });

    it('only accepts an unused, unexpired link of an unverified active customer', async () => {
      await verify();

      expect(prisma.emailVerificationToken.findFirst).toHaveBeenCalledWith({
        where: usable,
        select: { userId: true, user: { select: { email: true } } },
      });
      // Checked again, under the lock, by the update that spends it.
      expect(tx.emailVerificationToken.updateMany).toHaveBeenNthCalledWith(1, {
        where: usable,
        data: { usedAt: NOW },
      });
      expect(tx.$queryRaw.mock.invocationCallOrder[0]).toBeLessThan(
        tx.emailVerificationToken.updateMany.mock.invocationCallOrder[0],
      );
    });

    it('sets the chosen password, verifies and records it in one transaction', async () => {
      await expect(verify()).resolves.toBe(recipient.email);

      expect(hashPassword).toHaveBeenCalledWith(PASSWORD);
      expect(tx.authAccount.updateMany).toHaveBeenCalledWith({
        where: { userId: USER_ID, provider: 'EMAIL' },
        data: { passwordHash: 'new-hash' },
      });
      expect(tx.user.update).toHaveBeenCalledWith({
        where: { id: USER_ID },
        data: { isEmailVerified: true },
      });
      expect(tx.emailVerificationToken.updateMany).toHaveBeenNthCalledWith(2, {
        where: { userId: USER_ID, usedAt: null },
        data: { usedAt: NOW },
      });
      expect(audit.record).toHaveBeenCalledWith(tx, {
        action: 'CUSTOMER_EMAIL_VERIFIED',
        actorUserId: null,
        targetId: USER_ID,
        origin,
        metadata: {},
      });
      expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    });

    it('rejects an unusable token without hashing or writing anything', async () => {
      prisma.emailVerificationToken.findFirst.mockResolvedValue(null);

      await expect(verify()).rejects.toThrow(
        new BadRequestException(INVALID_VERIFICATION_LINK),
      );
      expect(hashPassword).not.toHaveBeenCalled();
      expect(prisma.$transaction).not.toHaveBeenCalled();
    });

    it('changes nothing if another request spent the token first', async () => {
      tx.emailVerificationToken.updateMany.mockResolvedValue({ count: 0 });

      await expect(verify()).rejects.toThrow(INVALID_VERIFICATION_LINK);
      expect(tx.authAccount.updateMany).not.toHaveBeenCalled();
      expect(tx.user.update).not.toHaveBeenCalled();
      expect(audit.record).not.toHaveBeenCalled();
    });

    it('propagates database failures so the transaction rolls back', async () => {
      const failure = new Error('connection lost');
      tx.user.update.mockRejectedValue(failure);

      await expect(verify()).rejects.toBe(failure);
    });
  });

  describe('resend', () => {
    const eligibleUser = {
      ...recipient,
      isActive: true,
      isEmailVerified: false,
      accounts: [{ id: 'account-id' }],
    };

    /** Resends, then lets the work that follows the response finish. */
    const resend = async () => {
      await service.resend('nimal@ceylora.example');
      await new Promise(setImmediate);
    };

    beforeEach(() => {
      prisma.user.findUnique.mockResolvedValue(eligibleUser);
      tx.emailVerificationToken.findMany.mockResolvedValue([]);
    });

    /** A link issued some time ago. */
    const issued = (agoMs: number, expired = false) => ({
      createdAt: new Date(NOW.getTime() - agoMs),
      expiresAt: new Date(NOW.getTime() + (expired ? -1 : 60_000)),
    });

    it('looks the user up by the normalized email with only needed fields', async () => {
      await resend();

      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { email: 'nimal@ceylora.example' },
        select: {
          id: true,
          email: true,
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

      await expect(resend()).resolves.toBeUndefined();
      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('locks the user row before checking the cooldown', async () => {
      await resend();

      expect(tx.$queryRaw).toHaveBeenCalledTimes(1);
      expect(tx.$queryRaw.mock.invocationCallOrder[0]).toBeLessThan(
        tx.emailVerificationToken.findMany.mock.invocationCallOrder[0],
      );
      const [sql, userId] = tx.$queryRaw.mock.calls[0] as [
        TemplateStringsArray,
        string,
      ];
      expect(sql.join('?')).toContain('FOR UPDATE');
      expect(userId).toBe(USER_ID);
    });

    it("counts the links issued within a link's lifetime", async () => {
      await resend();

      expect(tx.emailVerificationToken.findMany).toHaveBeenCalledWith({
        where: {
          userId: USER_ID,
          createdAt: {
            gt: new Date(NOW.getTime() - EMAIL_VERIFICATION_TTL_MS),
          },
        },
        select: { createdAt: true, expiresAt: true },
        orderBy: { createdAt: 'desc' },
      });
    });

    it('issues a new token and emails it after the transaction commits', async () => {
      await resend();

      const { tokenHash } = tx.emailVerificationToken.create.mock.calls[0][0]
        .data as { tokenHash: string };
      const { verificationUrl } = mailer.sendEmailVerification.mock
        .calls[0][0] as { verificationUrl: string };
      const sentToken = new URL(verificationUrl).hash.slice('#token='.length);

      expect(hashSecureToken(sentToken)).toBe(tokenHash);
      expect(events).toEqual(['commit', 'send']);
    });

    it.each([
      ['during the cooldown', [issued(RESEND_COOLDOWN_MS - 1)]],
      [
        'during the cooldown of a failed email',
        [issued(RESEND_COOLDOWN_MS - 1, true)],
      ],
      [
        'once the limit is reached',
        Array.from({ length: MAX_VERIFICATION_LINKS }, () => issued(120_000)),
      ],
    ])('sends nothing %s', async (_case, links) => {
      tx.emailVerificationToken.findMany.mockResolvedValue(links);

      await resend();

      expect(tx.emailVerificationToken.create).not.toHaveBeenCalled();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('does not count failed emails towards the limit', async () => {
      tx.emailVerificationToken.findMany.mockResolvedValue(
        Array.from({ length: MAX_VERIFICATION_LINKS }, (_, i) =>
          issued(120_000, i === 0),
        ),
      );

      await resend();

      expect(mailer.sendEmailVerification).toHaveBeenCalledTimes(1);
    });

    it('answers before the link is stored or sent', async () => {
      tx.$queryRaw.mockReturnValueOnce(new Promise(() => undefined));

      await expect(resend()).resolves.toBeUndefined();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
    });

    it('logs a failed transaction without its message, and sends nothing', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      tx.emailVerificationToken.create.mockRejectedValue(
        new Error('nimal@ceylora.example'),
      );

      await expect(resend()).resolves.toBeUndefined();
      expect(mailer.sendEmailVerification).not.toHaveBeenCalled();
      expect(String(logError.mock.calls[0][0])).toContain(USER_ID);
      expect(String(logError.mock.calls[0][0])).not.toContain('@');
      logError.mockRestore();
    });

    it('does not throw when the mailer fails', async () => {
      const logError = vi
        .spyOn(Logger.prototype, 'error')
        .mockImplementation(() => undefined);
      mailer.sendEmailVerification.mockRejectedValue(new Error('smtp down'));

      await expect(resend()).resolves.toBeUndefined();
      logError.mockRestore();
    });
  });
});
