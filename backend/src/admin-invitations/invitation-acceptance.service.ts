import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { createAdminAccount } from '../admin-auth/admin-account.js';
import {
  type ActivationResponse,
  AdminLoginService,
} from '../admin-auth/admin-login.service.js';
import { type MfaSetup, MfaService } from '../admin-auth/mfa.service.js';
import { AuditService } from '../audit/audit.service.js';
import type { AuthResult } from '../auth/auth.service.js';
import { hashPassword } from '../auth/password.js';
import { hashSecureToken } from '../auth/secure-token.js';
import type { SessionMetadata } from '../auth/session.service.js';
import { MfaMethod, Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { AcceptInvitationDto } from './dto/invitation.dto.js';
import {
  emailAlreadyRegistered,
  invalidInvitation,
  invitationNotStarted,
} from './invitation-errors.js';
import { expireOverdue, usable } from './invitation-expiry.js';

/** What the invitee may see before submitting anything. */
export interface InvitationPreview {
  email: string;
  expiresAt: Date;
}

/**
 * The invitee's side. No user exists until their first authenticator code is
 * correct: then the account, role, MFA and session are created in the same
 * transaction that spends the invitation.
 */
@Injectable()
export class InvitationAcceptanceService {
  private readonly logger = new Logger(InvitationAcceptanceService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly mfa: MfaService,
    private readonly adminLogin: AdminLoginService,
    private readonly audit: AuditService,
  ) {}

  async preview(token: string, now = new Date()): Promise<InvitationPreview> {
    const { email, expiresAt } = await this.findUsable(token, now);
    return { email, expiresAt };
  }

  /**
   * Stores the chosen password and a new TOTP secret, and returns the QR code.
   * May be repeated until activation: the latest submission replaces both, so
   * a password can never be paired with someone else's authenticator.
   */
  async accept(
    { token, firstName, lastName, password }: AcceptInvitationDto,
    now = new Date(),
  ): Promise<MfaSetup> {
    const { id, email, tokenHash } = await this.findUsable(token, now);
    const registered = await this.prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (registered) throw emailAlreadyRegistered();

    const accountId = randomUUID();
    const passwordHash = await hashPassword(password);
    const { secretEncrypted, setup } = await this.mfa.createSecret(
      accountId,
      email,
    );
    const submission = {
      accountId,
      firstName,
      lastName: lastName ?? null,
      passwordHash,
      secretEncrypted,
    };
    await this.prisma.$transaction(async (tx) => {
      // Locks the row, so a concurrent resend or revoke cannot be missed.
      const { count } = await tx.adminInvitation.updateMany({
        where: { id, tokenHash, ...usable(now) },
        data: { updatedAt: now },
      });
      if (count !== 1) throw invalidInvitation();
      await tx.adminInvitationEnrollment.upsert({
        where: { invitationId: id },
        create: { invitationId: id, ...submission },
        update: submission,
        select: { invitationId: true },
      });
    });
    return setup;
  }

  /**
   * Checks the first authenticator code, creates the account and signs it in,
   * all or nothing: a wrong code leaves the invitation pending and no user.
   */
  async activate(
    token: string,
    code: string,
    metadata: SessionMetadata,
    now = new Date(),
  ): Promise<AuthResult<ActivationResponse>> {
    const { id, email, tokenHash } = await this.findUsable(token, now);

    const { user, recoveryCodes, refresh } = await this.prisma
      .$transaction(async (tx) => {
        // Atomic: a concurrent activation, resend or revoke waits on this row
        // and then matches nothing.
        const { count } = await tx.adminInvitation.updateMany({
          where: { id, tokenHash, ...usable(now) },
          data: { status: 'ACCEPTED', acceptedAt: now },
        });
        if (count !== 1) throw invalidInvitation();

        const user = await this.createJuniorAdmin(tx, id, email);
        const recoveryCodes = await this.mfa.activate(
          tx,
          user.id,
          code,
          metadata,
          now,
        );
        await this.audit.record(tx, {
          action: 'ADMIN_INVITATION_ACCEPTED',
          actorUserId: user.id,
          targetId: id,
          origin: metadata,
          metadata: {},
        });
        const refresh = await this.adminLogin.openSession(
          tx,
          user.id,
          MfaMethod.TOTP,
          metadata,
          now,
        );
        return { user, recoveryCodes, refresh };
      })
      .catch((error: unknown) => {
        // Only users.email can collide: someone registered it meanwhile. That
        // account is left untouched.
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === 'P2002'
        ) {
          throw emailAlreadyRegistered();
        }
        throw error;
      });

    this.logger.log(`Admin invitation ${id} accepted by user ${user.id}`);
    const login = await this.adminLogin.buildLogin(user, refresh);
    return { ...login, body: { ...login.body, recoveryCodes } };
  }

  /** Turns the submission into an account. The role is fixed here, not input. */
  private async createJuniorAdmin(
    tx: Prisma.TransactionClient,
    invitationId: string,
    email: string,
  ) {
    const submission = await tx.adminInvitationEnrollment.findUnique({
      where: { invitationId },
      select: {
        accountId: true,
        firstName: true,
        lastName: true,
        passwordHash: true,
        secretEncrypted: true,
      },
    });
    if (!submission) throw invitationNotStarted();
    // Holding the emailed token proves control of the address.
    const user = await createAdminAccount(tx, {
      ...submission,
      email,
      role: RoleName.JUNIOR_SUPER_ADMIN,
    });
    await tx.adminInvitationEnrollment.deleteMany({ where: { invitationId } });
    return user;
  }

  private async findUsable(token: string, now: Date) {
    const tokenHash = hashSecureToken(token);
    const invitation = await this.prisma.adminInvitation.findUnique({
      where: { tokenHash },
      select: { id: true, email: true, status: true, expiresAt: true },
    });
    if (invitation?.status !== 'PENDING') throw invalidInvitation();
    if (invitation.expiresAt <= now) {
      const { id } = invitation;
      await this.prisma.$transaction((tx) => expireOverdue(tx, { id }, now));
      throw invalidInvitation();
    }
    return { ...invitation, tokenHash };
  }
}
