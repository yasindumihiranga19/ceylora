import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { RequestOrigin } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import type { Env } from '../config/env.schema.js';
import { AuthProvider, type Prisma } from '../generated/prisma/client.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { canResetPassword } from './customer-eligibility.js';
import type { VerifyEmailDto } from './dto/verify-email.dto.js';
import { lockUser } from './lock-user.js';
import { hashPassword } from './password.js';
import {
  buildTokenUrl,
  generateSecureToken,
  hashSecureToken,
} from './secure-token.js';

export const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000;
export const RESEND_COOLDOWN_MS = 60 * 1000;
/**
 * Per account, within a token's lifetime. So whenever this stops new emails,
 * every link counted still works: nobody can lock the owner out by asking.
 */
export const MAX_VERIFICATION_LINKS = 5;
export const INVALID_VERIFICATION_LINK = 'Invalid or expired verification link';

export interface VerificationRecipient {
  id: string;
  email: string;
}

@Injectable()
export class EmailVerificationService {
  private readonly logger = new Logger(EmailVerificationService.name);
  private readonly verificationPageUrl: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly mailer: Mailer,
    private readonly audit: AuditService,
    config: ConfigService<Env, true>,
  ) {
    this.verificationPageUrl = config.get('EMAIL_VERIFICATION_URL', {
      infer: true,
    });
  }

  /**
   * Issues a new token for the user inside the caller's transaction and
   * returns the raw value, which is never stored. Earlier links keep working,
   * so asking for more cannot break the one in the owner's inbox. Using any of
   * them spends them all.
   */
  async issueToken(
    tx: Prisma.TransactionClient,
    userId: string,
    now = new Date(),
  ): Promise<string> {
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
        verificationUrl: buildTokenUrl(this.verificationPageUrl, token),
      });
    } catch (error) {
      // Only the error's name: a provider's message can quote the email,
      // which contains the link.
      this.logger.error(
        `Failed to send verification email to user ${recipient.id}: ${
          error instanceof Error ? error.name : 'unknown error'
        }`,
      );
      await this.expireUnsentToken(recipient.id, token);
    }
  }

  /** Nobody received this link, so it must not count towards the limit. */
  private async expireUnsentToken(
    userId: string,
    token: string,
  ): Promise<void> {
    try {
      await this.prisma.emailVerificationToken.updateMany({
        where: { tokenHash: hashSecureToken(token) },
        data: { expiresAt: new Date() },
      });
    } catch (error) {
      this.logger.error(
        `Failed to expire an unsent verification link for user ${userId}: ${
          error instanceof Error ? error.name : 'unknown error'
        }`,
      );
    }
  }

  /**
   * Consumes a token, sets the password its holder chose and marks the email
   * verified, atomically. Only an active, unverified customer can be changed
   * this way. Unknown, expired, used and ineligible tokens all fail alike.
   * Returns the verified address.
   */
  async verify(
    { token: rawToken, password }: VerifyEmailDto,
    origin: RequestOrigin,
    now = new Date(),
  ): Promise<string> {
    const usable = {
      tokenHash: hashSecureToken(rawToken),
      usedAt: null,
      expiresAt: { gt: now },
      // Never a verified account or an admin: this sets a password.
      user: { ...canResetPassword, isEmailVerified: false },
    } satisfies Prisma.EmailVerificationTokenWhereInput;

    // Checked first, so a made-up token does not cost a password hash.
    const token = await this.prisma.emailVerificationToken.findFirst({
      where: usable,
      select: { userId: true, user: { select: { email: true } } },
    });
    if (!token) throw new BadRequestException(INVALID_VERIFICATION_LINK);
    const { userId } = token;
    const passwordHash = await hashPassword(password);

    await this.prisma.$transaction(async (tx) => {
      await lockUser(tx, userId);
      // Single use: checked again under the lock, so only one request wins.
      const { count } = await tx.emailVerificationToken.updateMany({
        where: usable,
        data: { usedAt: now },
      });
      if (count !== 1) {
        throw new BadRequestException(INVALID_VERIFICATION_LINK);
      }

      // Replaces whatever was there: nothing set before now can sign in.
      const replaced = await tx.authAccount.updateMany({
        where: { userId, provider: AuthProvider.EMAIL },
        data: { passwordHash },
      });
      if (replaced.count !== 1) {
        throw new Error(`User ${userId} has no password`);
      }
      await tx.user.update({
        where: { id: userId },
        data: { isEmailVerified: true },
      });
      // Any other outstanding link for this user is now pointless.
      await tx.emailVerificationToken.updateMany({
        where: { userId, usedAt: null },
        data: { usedAt: now },
      });
      await this.audit.record(tx, {
        action: 'CUSTOMER_EMAIL_VERIFIED',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: {},
      });
    });
    return token.user.email;
  }

  /**
   * Sends a fresh link if the email belongs to an active, unverified EMAIL
   * account, no link was issued in the last minute and the limit is not
   * reached. Otherwise does nothing.
   * Resolves after the same single lookup either way: neither the answer nor
   * its timing shows whether the account exists.
   */
  async resend(email: string): Promise<void> {
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: {
        id: true,
        email: true,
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
    void this.sendNewLink(user);
  }

  /** Runs after the response, so it must never reject. */
  private async sendNewLink(user: VerificationRecipient): Promise<void> {
    try {
      const now = new Date();
      const token = await this.prisma.$transaction(async (tx) => {
        // Locks the user row so concurrent resends are serialized and the
        // cooldown check below cannot be raced.
        await lockUser(tx, user.id);

        const recent = await tx.emailVerificationToken.findMany({
          where: {
            userId: user.id,
            createdAt: {
              gt: new Date(now.getTime() - EMAIL_VERIFICATION_TTL_MS),
            },
          },
          select: { createdAt: true, expiresAt: true },
          orderBy: { createdAt: 'desc' },
        });
        const unexpired = recent.filter(({ expiresAt }) => expiresAt > now);
        // The cooldown counts failed emails too, to spare a struggling provider.
        const latest = recent[0]?.createdAt.getTime() ?? 0;
        if (
          unexpired.length >= MAX_VERIFICATION_LINKS ||
          now.getTime() - latest < RESEND_COOLDOWN_MS
        ) {
          return null;
        }

        return this.issueToken(tx, user.id, now);
      });

      if (token) {
        await this.sendVerificationEmail(user, token);
      }
    } catch (error) {
      const { name, code } = (error ?? {}) as { name?: string; code?: string };
      this.logger.error(
        `Failed to issue a verification link for user ${user.id}: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
      );
    }
  }
}
