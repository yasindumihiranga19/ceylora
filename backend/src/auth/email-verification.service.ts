import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Env } from '../config/env.schema.js';
import { AuthProvider, type Prisma } from '../generated/prisma/client.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { generateSecureToken, hashSecureToken } from './secure-token.js';

export const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000;
export const RESEND_COOLDOWN_MS = 60 * 1000;
export const INVALID_VERIFICATION_LINK = 'Invalid or expired verification link';

export interface VerificationRecipient {
  id: string;
  email: string;
  firstName: string;
}

@Injectable()
export class EmailVerificationService {
  private readonly logger = new Logger(EmailVerificationService.name);
  private readonly verificationPageUrl: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly mailer: Mailer,
    config: ConfigService<Env, true>,
  ) {
    this.verificationPageUrl = config.get('EMAIL_VERIFICATION_URL', {
      infer: true,
    });
  }

  /**
   * Issues a new token for the user inside the caller's transaction and
   * returns the raw value, which is never stored. Any earlier unused token is
   * invalidated, so at most one link works at a time.
   */
  async issueToken(
    tx: Prisma.TransactionClient,
    userId: string,
    now = new Date(),
  ): Promise<string> {
    await tx.emailVerificationToken.updateMany({
      where: { userId, usedAt: null },
      data: { usedAt: now },
    });

    const token = generateSecureToken();
    await tx.emailVerificationToken.create({
      data: {
        userId,
        tokenHash: hashSecureToken(token),
        expiresAt: new Date(now.getTime() + EMAIL_VERIFICATION_TTL_MS),
      },
    });
    return token;
  }

  /**
   * Emails the verification link. Call only after the transaction that issued
   * the token has committed. Failures are logged, not thrown: the account
   * stays valid and the customer can request a new link.
   */
  async sendVerificationEmail(
    recipient: VerificationRecipient,
    token: string,
  ): Promise<void> {
    try {
      await this.mailer.sendEmailVerification({
        to: recipient.email,
        firstName: recipient.firstName,
        verificationUrl: this.buildVerificationUrl(token),
      });
    } catch (error) {
      // Neither the token nor the link is logged.
      this.logger.error(
        `Failed to send verification email to user ${recipient.id}: ${
          error instanceof Error ? error.message : 'unknown error'
        }`,
      );
    }
  }

  /**
   * Consumes a token and marks its user's email verified, atomically.
   * Unknown, expired, used and inactive-user tokens all fail the same way.
   */
  async verify(rawToken: string): Promise<void> {
    const tokenHash = hashSecureToken(rawToken);
    const now = new Date();

    const verified = await this.prisma.$transaction(async (tx) => {
      const token = await tx.emailVerificationToken.findUnique({
        where: { tokenHash },
        select: {
          id: true,
          userId: true,
          user: { select: { isActive: true } },
        },
      });
      if (!token || !token.user.isActive) return false;

      // Single use: only one request can flip used_at from NULL, and only
      // before expiry. A concurrent request waits on the row lock, then
      // re-checks the condition and updates nothing.
      const { count } = await tx.emailVerificationToken.updateMany({
        where: { id: token.id, usedAt: null, expiresAt: { gt: now } },
        data: { usedAt: now },
      });
      if (count !== 1) return false;

      await tx.user.update({
        where: { id: token.userId },
        data: { isEmailVerified: true },
      });
      // Any other outstanding link for this user is now pointless.
      await tx.emailVerificationToken.updateMany({
        where: { userId: token.userId, usedAt: null },
        data: { usedAt: now },
      });
      return true;
    });

    if (!verified) {
      throw new BadRequestException(INVALID_VERIFICATION_LINK);
    }
  }

  /**
   * Sends a fresh link if the email belongs to an active, unverified EMAIL
   * account and no link was issued in the last minute. Otherwise does nothing.
   * Callers must respond identically either way, so existence is not revealed.
   */
  async resend(email: string): Promise<void> {
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: {
        id: true,
        email: true,
        firstName: true,
        isActive: true,
        isEmailVerified: true,
        accounts: {
          where: { provider: AuthProvider.EMAIL },
          select: { id: true },
        },
      },
    });
    if (
      !user ||
      !user.isActive ||
      user.isEmailVerified ||
      user.accounts.length === 0
    ) {
      return;
    }

    const now = new Date();
    const token = await this.prisma.$transaction(async (tx) => {
      // Locks the user row so concurrent resends are serialized and the
      // cooldown check below cannot be raced.
      await tx.$queryRaw`SELECT id FROM users WHERE id = ${user.id}::uuid FOR UPDATE`;

      const recent = await tx.emailVerificationToken.findFirst({
        where: {
          userId: user.id,
          createdAt: { gt: new Date(now.getTime() - RESEND_COOLDOWN_MS) },
        },
        select: { id: true },
      });
      if (recent) return null;

      return this.issueToken(tx, user.id, now);
    });

    if (token) {
      await this.sendVerificationEmail(user, token);
    }
  }

  private buildVerificationUrl(token: string): string {
    const url = new URL(this.verificationPageUrl);
    // A fragment never reaches servers, proxies or Referer headers.
    url.hash = `token=${token}`;
    return url.toString();
  }
}
