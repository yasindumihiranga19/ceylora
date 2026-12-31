import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { AuditActor, RequestOrigin } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import type { Env } from '../config/env.schema.js';
import { AuthProvider, type Prisma } from '../generated/prisma/client.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuthService } from './auth.service.js';
import { canResetPassword } from './customer-eligibility.js';
import type {
  ChangePasswordDto,
  ResetPasswordDto,
} from './dto/password.dto.js';
import { lockUser } from './lock-user.js';
import { hashPassword } from './password.js';
import { PasswordAttempts } from './password-attempts.js';
import {
  buildTokenUrl,
  generateSecureToken,
  hashSecureToken,
} from './secure-token.js';
import { SessionService } from './session.service.js';

/**
 * The limit below counts delivered links that have not expired, used or not.
 * So whenever it stops new emails, the last link still works unless it was
 * used: nobody can lock a customer out by asking.
 */
export const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000;
export const MAX_RESETS_PER_HOUR = 5;
export const RESET_COOLDOWN_MS = 60 * 1000;
export const INVALID_RESET_LINK = 'Invalid or expired password reset link';

interface ResetRecipient {
  id: string;
  email: string;
}

interface IssuedLink {
  id: string;
  token: string;
  expiresAt: Date;
  createdAt: Date;
}

/** Changing a customer's password, with the current one or an emailed link. */
@Injectable()
export class CustomerPasswordService {
  private readonly logger = new Logger(CustomerPasswordService.name);
  private readonly resetPageUrl: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly auth: AuthService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
    private readonly mailer: Mailer,
    private readonly attempts: PasswordAttempts,
    config: ConfigService<Env, true>,
  ) {
    this.resetPageUrl = config.get('PASSWORD_RESET_URL', { infer: true });
  }

  /**
   * Emails a reset link if the address belongs to a customer who can use one.
   * Resolves after the same single lookup either way: neither the answer nor
   * its timing shows whether the account exists.
   */
  async requestReset(email: string, origin: RequestOrigin): Promise<void> {
    const user = await this.prisma.user.findFirst({
      where: { email, ...canResetPassword },
      select: { id: true, email: true },
    });
    if (user) void this.sendResetLink(user, origin);
  }

  /** Runs after the response, so it must never reject. */
  private async sendResetLink(
    user: ResetRecipient,
    origin: RequestOrigin,
  ): Promise<void> {
    let step = 'store the password reset link (check the database)';
    try {
      const link = await this.issueToken(user.id, origin);
      if (!link) return;
      // Only after commit: an email is never sent for a token not stored.
      step = 'send the password reset email';
      const delivered = await this.deliver(user, link);
      step = 'update the password reset links (check the database)';
      await (delivered
        ? this.discardOlderTokens(user.id, link)
        : this.expireToken(link));
    } catch (error) {
      this.logFailure(step, user.id, error);
    }
  }

  /** Whether the provider accepted the email. */
  private async deliver(
    user: ResetRecipient,
    { token, expiresAt }: IssuedLink,
  ): Promise<boolean> {
    try {
      await this.mailer.sendPasswordReset({
        to: user.email,
        resetUrl: buildTokenUrl(this.resetPageUrl, token),
        expiresAt,
      });
      return true;
    } catch (error) {
      this.logFailure('send the password reset email', user.id, error);
      return false;
    }
  }

  /** Only the error's name and code: its message can quote the link. */
  private logFailure(step: string, userId: string, error: unknown): void {
    const { name, code } = (error ?? {}) as { name?: string; code?: string };
    this.logger.error(
      `Failed to ${step} for user ${userId}: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
    );
  }

  /** Once a newer link has been delivered, earlier ones stop working. */
  private async discardOlderTokens(
    userId: string,
    { createdAt }: IssuedLink,
  ): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await lockUser(tx, userId);
      await tx.passwordResetToken.updateMany({
        // Not newer ones: a slow provider may finish after the next request.
        where: { userId, usedAt: null, createdAt: { lt: createdAt } },
        data: { usedAt: new Date() },
      });
    });
  }

  /** Nobody received this link, so it must not count towards the limit. */
  private async expireToken({ id }: IssuedLink): Promise<void> {
    await this.prisma.passwordResetToken.updateMany({
      where: { id },
      data: { expiresAt: new Date() },
    });
  }

  /** Null if too many were requested recently. Earlier links keep working. */
  private issueToken(
    userId: string,
    origin: RequestOrigin,
    now = new Date(),
  ): Promise<IssuedLink | null> {
    return this.prisma.$transaction(async (tx) => {
      // Requests for one account run in turn, so the limits cannot be raced.
      await lockUser(tx, userId);
      const recent = await tx.passwordResetToken.findMany({
        where: {
          userId,
          createdAt: { gt: new Date(now.getTime() - PASSWORD_RESET_TTL_MS) },
        },
        select: { createdAt: true, expiresAt: true },
        orderBy: { createdAt: 'desc' },
      });
      const unexpired = recent.filter(({ expiresAt }) => expiresAt > now);
      // The cooldown counts failed emails too, to spare a struggling provider.
      const latest = recent[0]?.createdAt.getTime() ?? 0;
      if (
        unexpired.length >= MAX_RESETS_PER_HOUR ||
        now.getTime() - latest < RESET_COOLDOWN_MS
      ) {
        return null;
      }

      const token = generateSecureToken();
      const expiresAt = new Date(now.getTime() + PASSWORD_RESET_TTL_MS);
      const { id, createdAt } = await tx.passwordResetToken.create({
        data: { userId, tokenHash: hashSecureToken(token), expiresAt },
        select: { id: true, createdAt: true },
      });
      await this.audit.record(tx, {
        action: 'CUSTOMER_PASSWORD_RESET_REQUESTED',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: {},
      });
      return { id, token, expiresAt, createdAt };
    });
  }

  /**
   * Consumes a link, sets the password and ends every session, atomically.
   * Unknown, expired, used and ineligible tokens all fail the same way.
   * Returns the account's address.
   */
  async reset(
    { token: rawToken, password }: ResetPasswordDto,
    origin: RequestOrigin,
    now = new Date(),
  ): Promise<string> {
    const usable = {
      tokenHash: hashSecureToken(rawToken),
      usedAt: null,
      expiresAt: { gt: now },
      user: canResetPassword,
    } satisfies Prisma.PasswordResetTokenWhereInput;

    // Checked first, so a made-up token does not cost a password hash.
    const token = await this.prisma.passwordResetToken.findFirst({
      where: usable,
      select: { userId: true },
    });
    if (!token) throw new BadRequestException(INVALID_RESET_LINK);
    const { userId } = token;
    const passwordHash = await hashPassword(password);

    const email = await this.prisma.$transaction(async (tx) => {
      await lockUser(tx, userId);
      // Single use: checked again under the lock, so only one request wins.
      const { count } = await tx.passwordResetToken.updateMany({
        where: usable,
        data: { usedAt: now },
      });
      if (count !== 1) throw new BadRequestException(INVALID_RESET_LINK);

      // The link reached this mailbox, which is what verification proves.
      const user = await tx.user.update({
        where: { id: userId },
        data: { isEmailVerified: true },
        select: { email: true },
      });
      // Likewise any verification link still in that mailbox.
      await tx.emailVerificationToken.updateMany({
        where: { userId, usedAt: null },
        data: { usedAt: now },
      });
      const sessionsRevoked = await this.replacePassword(
        tx,
        userId,
        passwordHash,
        now,
      );
      await this.audit.record(tx, {
        action: 'CUSTOMER_PASSWORD_RESET',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: { sessionsRevoked },
      });
      return user.email;
    });
    this.attempts.forget('login', email);
    this.attempts.forget('known device login', email);
    this.attempts.forget('password change', userId);
    void this.sendChangedNotice(userId, email, now);
    return email;
  }

  /**
   * Changes the password of the signed-in customer and ends every session,
   * this one included: a stolen session must not survive the change. Wrong
   * current passwords are limited: that session could be used to guess it.
   */
  change(
    dto: ChangePasswordDto,
    actor: AuditActor,
    now = new Date(),
  ): Promise<void> {
    return this.attempts.guard('password change', actor.userId, () =>
      this.changeIfCorrect(dto, actor, now),
    );
  }

  private async changeIfCorrect(
    { currentPassword, newPassword }: ChangePasswordDto,
    actor: AuditActor,
    now: Date,
  ): Promise<void> {
    const { userId } = actor;
    const { email } = await this.prisma.user.findUniqueOrThrow({
      where: { id: userId },
      select: { email: true },
    });
    const known = await this.auth.verifyCredentials({
      email,
      password: currentPassword,
    });
    if (known?.id !== userId) {
      await this.audit.recordDenial({
        action: 'CUSTOMER_PASSWORD_CHANGE_DENIED',
        actorUserId: userId,
        targetId: userId,
        origin: actor,
        metadata: {},
      });
      throw currentPasswordIncorrect();
    }
    const passwordHash = await hashPassword(newPassword);

    await this.prisma.$transaction(async (tx) => {
      await lockUser(tx, userId);
      // A reset or deactivation may have happened since the check above.
      if (!(await this.auth.isStillValid(tx, userId, known.account))) {
        throw currentPasswordIncorrect();
      }
      const sessionsRevoked = await this.replacePassword(
        tx,
        userId,
        passwordHash,
        now,
      );
      await this.audit.record(tx, {
        action: 'CUSTOMER_PASSWORD_CHANGED',
        actorUserId: userId,
        targetId: userId,
        origin: actor,
        metadata: { sessionsRevoked },
      });
    });
    void this.sendChangedNotice(userId, email, now);
  }

  /**
   * Tells the owner, in case it was someone else. Called only after the change
   * is saved, and not awaited: it must never delay, fail or undo the change.
   */
  private async sendChangedNotice(
    userId: string,
    to: string,
    changedAt: Date,
  ): Promise<void> {
    try {
      await this.mailer.sendPasswordChanged({ to, changedAt });
    } catch (error) {
      this.logFailure('send the password changed notice', userId, error);
    }
  }

  /** Returns how many sessions ended. The caller holds the user's lock. */
  private async replacePassword(
    tx: Prisma.TransactionClient,
    userId: string,
    passwordHash: string,
    now: Date,
  ): Promise<number> {
    const { count } = await tx.authAccount.updateMany({
      where: { userId, provider: AuthProvider.EMAIL },
      data: { passwordHash },
    });
    if (count !== 1) throw new Error(`User ${userId} has no password`);
    await this.discardTokens(tx, userId, now);
    return this.sessions.revokeAll(userId, now, tx);
  }

  private async discardTokens(
    tx: Prisma.TransactionClient,
    userId: string,
    now: Date,
  ): Promise<void> {
    await tx.passwordResetToken.updateMany({
      where: { userId, usedAt: null },
      data: { usedAt: now },
    });
  }
}

const currentPasswordIncorrect = () =>
  new BadRequestException({
    statusCode: 400,
    error: 'Bad Request',
    code: 'CURRENT_PASSWORD_INCORRECT',
    message: 'The current password is incorrect',
  });
