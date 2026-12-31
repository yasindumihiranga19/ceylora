import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID } from 'node:crypto';
import type { RequestOrigin } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { lockUser } from '../auth/lock-user.js';
import { PasswordAttempts } from '../auth/password-attempts.js';
import { buildTokenUrl } from '../auth/secure-token.js';
import { Signer, SIGNATURE_PATTERN } from '../auth/signer.js';
import type { Env } from '../config/env.schema.js';
import {
  AuthProvider,
  type Prisma,
  RoleName,
} from '../generated/prisma/client.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';

/**
 * At least as long as the window of the limit below. So whenever the limit
 * stops new emails, one of the earlier links still works: nobody can keep an
 * admin out by asking for links.
 */
export const SIGN_IN_LINK_TTL_MS = 60 * 60 * 1000;
export const MAX_SIGN_IN_LINKS_PER_HOUR = 5;
export const SIGN_IN_LINK_COOLDOWN_MS = 60 * 1000;
export const INVALID_SIGN_IN_LINK = 'Invalid or expired sign-in link';

const HOUR_MS = 60 * 60 * 1000;

const UUID = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}';

/** <user id>.<link id>.<expiry>.<signature> */
export const SIGN_IN_LINK_TOKEN_PATTERN = new RegExp(
  `^(${UUID})\\.(${UUID})\\.(\\d{1,15})\\.(${SIGNATURE_PATTERN})$`,
);

/** Active, verified admins with a password. */
const canUseLink = {
  isActive: true,
  isEmailVerified: true,
  roles: {
    some: {
      role: {
        name: {
          in: [RoleName.SENIOR_SUPER_ADMIN, RoleName.JUNIOR_SUPER_ADMIN],
        },
      },
    },
  },
} satisfies Prisma.UserWhereInput;

/**
 * Lets an admin sign in on a new browser while strangers use up the limit on
 * password attempts (PasswordAttempts). The emailed link only makes the
 * browser known: the password and MFA are still needed.
 *
 * The link is signed instead of stored. It stops working when the password
 * changes. It works once: the audit record of its use, which nobody can remove
 * while the link could still work, is what refuses it from then on. So this
 * holds across restarts and instances.
 */
@Injectable()
export class SignInLinkService {
  private readonly logger = new Logger(SignInLinkService.name);
  private readonly signer: Signer;
  private readonly pageUrl: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly mailer: Mailer,
    private readonly attempts: PasswordAttempts,
    config: ConfigService<Env, true>,
  ) {
    this.signer = new Signer(config, 'ceylora admin sign-in link');
    this.pageUrl = config.get('ADMIN_SIGN_IN_LINK_URL', { infer: true });
  }

  /**
   * Emails a link if the address belongs to an admin. Call without awaiting,
   * so the response cannot show whether it does. It therefore never rejects.
   */
  async send(email: string, origin: RequestOrigin): Promise<void> {
    try {
      const account = await this.findAccount(this.prisma, { email });
      const linkId = randomUUID();
      if (!account || !(await this.claim(account.userId, linkId, origin))) {
        return;
      }

      const expiresAt = Date.now() + SIGN_IN_LINK_TTL_MS;
      const signature = this.signer.sign(
        account.userId,
        linkId,
        expiresAt,
        account.passwordHash,
      );
      await this.mailer.sendAdminSignInLink({
        to: account.email,
        linkUrl: buildTokenUrl(
          this.pageUrl,
          `${account.userId}.${linkId}.${expiresAt}.${signature}`,
        ),
        expiresAt: new Date(expiresAt),
      });
    } catch (error) {
      // Only the error's name and code: its message can quote the link.
      const { name, code } = (error ?? {}) as { name?: string; code?: string };
      this.logger.error(
        `Failed to send an admin sign-in link: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
      );
    }
  }

  /**
   * Spends a link and returns the admin's address, whose browser may then be
   * remembered. Starts no session. Every unusable link fails the same way.
   */
  async use(token: string, origin: RequestOrigin): Promise<string> {
    // Checked first, so a made-up token never locks anyone's row.
    const { userId, linkId } = await this.verify(this.prisma, token);

    const email = await this.prisma.$transaction(async (tx) => {
      // Uses of one admin's links run in turn, on every instance. So whoever
      // comes second finds the record that the first one saved.
      await lockUser(tx, userId);
      const used = await tx.auditLog.findFirst({
        where: {
          targetType: 'USER',
          targetId: userId,
          action: 'ADMIN_SIGN_IN_LINK_USED',
          metadata: { path: ['linkId'], equals: linkId },
        },
        select: { id: true },
      });
      if (used) throw invalidLink();
      // Again: the account may have changed before the lock was granted.
      const { email } = await this.verify(tx, token);

      await this.audit.record(tx, {
        action: 'ADMIN_SIGN_IN_LINK_USED',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: { linkId },
      });
      return email;
    });
    // Someone with a stolen cookie may have used this limit up as well.
    this.attempts.forget('known device login', email);
    return email;
  }

  /** The address of the admin whom an unexpired, genuine link belongs to. */
  private async verify(db: Database, token: string) {
    const [, userId, linkId, expiry, signature] =
      SIGN_IN_LINK_TOKEN_PATTERN.exec(token) ?? [];
    const expiresAt = Number(expiry);
    if (!userId || expiresAt <= Date.now()) throw invalidLink();

    const account = await this.findAccount(db, { id: userId });
    if (
      !account ||
      !this.signer.matches(
        signature,
        userId,
        linkId,
        expiresAt,
        account.passwordHash,
      )
    ) {
      throw invalidLink();
    }
    return { userId, linkId, email: account.email };
  }

  private async findAccount(
    db: Database,
    user: { id: string } | { email: string },
  ) {
    const account = await db.authAccount.findFirst({
      where: { provider: AuthProvider.EMAIL, user: { ...user, ...canUseLink } },
      select: {
        userId: true,
        passwordHash: true,
        user: { select: { email: true } },
      },
    });
    if (!account?.passwordHash) return null;
    const { userId, passwordHash } = account;
    return { userId, passwordHash, email: account.user.email };
  }

  /**
   * Records the link unless too many were recorded recently. The audit log is
   * the limit's storage, so it holds across restarts and instances. A link
   * that then fails to send still counts.
   */
  private claim(
    userId: string,
    linkId: string,
    origin: RequestOrigin,
    now = Date.now(),
  ): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      // Requests for one account run in turn, so the limit cannot be raced.
      await lockUser(tx, userId);
      const recent = await tx.auditLog.findMany({
        where: {
          targetType: 'USER',
          targetId: userId,
          action: 'ADMIN_SIGN_IN_LINK_REQUESTED',
          createdAt: { gt: new Date(now - HOUR_MS) },
        },
        orderBy: { createdAt: 'desc' },
        take: MAX_SIGN_IN_LINKS_PER_HOUR,
        select: { createdAt: true },
      });
      const tooSoon =
        recent.length > 0 &&
        recent[0].createdAt.getTime() > now - SIGN_IN_LINK_COOLDOWN_MS;
      if (tooSoon || recent.length >= MAX_SIGN_IN_LINKS_PER_HOUR) return false;

      await this.audit.record(tx, {
        action: 'ADMIN_SIGN_IN_LINK_REQUESTED',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: { linkId },
      });
      return true;
    });
  }
}

type Database = Pick<Prisma.TransactionClient, 'authAccount'>;

const invalidLink = () => new BadRequestException(INVALID_SIGN_IN_LINK);
