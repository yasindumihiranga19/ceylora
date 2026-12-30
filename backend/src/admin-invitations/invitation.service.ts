import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { AuditActor } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import {
  buildTokenUrl,
  generateSecureToken,
  hashSecureToken,
} from '../auth/secure-token.js';
import { type Page, pageArgs } from '../common/pagination.js';
import type { Env } from '../config/env.schema.js';
import { AdminInvitationStatus, Prisma } from '../generated/prisma/client.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { ListInvitationsDto } from './dto/invitation.dto.js';
import {
  emailAlreadyRegistered,
  invitationAlreadyPending,
  invitationChanged,
  invitationExpired,
  invitationNotFound,
  invitationNotPending,
} from './invitation-errors.js';
import { expireOverdue, usable } from './invitation-expiry.js';

export const INVITATION_TTL_MS = 24 * 60 * 60 * 1000;

/** Never includes the token hash or anything the invitee has submitted. */
const invitationSelect = {
  id: true,
  email: true,
  status: true,
  expiresAt: true,
  emailSentAt: true,
  acceptedAt: true,
  revokedAt: true,
  createdAt: true,
  updatedAt: true,
  invitedBy: {
    select: { id: true, firstName: true, lastName: true, email: true },
  },
} as const satisfies Prisma.AdminInvitationSelect;

export type InvitationView = Prisma.AdminInvitationGetPayload<{
  select: typeof invitationSelect;
}>;

/**
 * SENT: a provider accepted the email. FAILED: it did not, so resend.
 * SIMULATED: no provider is configured (development and tests only).
 */
export type EmailDelivery = 'SENT' | 'FAILED' | 'SIMULATED';

export interface InvitationDeliveryResponse {
  invitation: InvitationView;
  emailDelivery: EmailDelivery;
}

/** Senior admins' side of invitations. Access is enforced by the controller. */
@Injectable()
export class InvitationService {
  private readonly logger = new Logger(InvitationService.name);
  private readonly acceptancePageUrl: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly mailer: Mailer,
    private readonly audit: AuditService,
    config: ConfigService<Env, true>,
  ) {
    this.acceptancePageUrl = config.get('ADMIN_INVITATION_URL', {
      infer: true,
    });
  }

  /** Invites a junior admin. The email is sent only after the commit. */
  async create(
    email: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<InvitationDeliveryResponse> {
    await this.assertEmailUnregistered(email);

    const token = generateSecureToken();
    const invitation = await this.insert(email, actor, token, now);
    this.logger.log(
      `Admin invitation ${invitation.id} created by user ${actor.userId}`,
    );
    return this.deliver(invitation, token);
  }

  async list(
    { status, ...pagination }: ListInvitationsDto,
    now = new Date(),
  ): Promise<Page<InvitationView>> {
    const where = status ? statusFilter(status, now) : {};
    const [total, rows] = await Promise.all([
      this.prisma.adminInvitation.count({ where }),
      this.prisma.adminInvitation.findMany({
        where,
        select: invitationSelect,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        ...pageArgs(pagination),
      }),
    ]);
    return {
      items: rows.map((row) => withCurrentStatus(row, now)),
      total,
      ...pagination,
    };
  }

  async get(id: string, now = new Date()): Promise<InvitationView> {
    const row = await this.prisma.adminInvitation.findUnique({
      where: { id },
      select: invitationSelect,
    });
    if (!row) throw invitationNotFound();
    return withCurrentStatus(row, now);
  }

  /**
   * Sends a new link with a new 24 hours. The previous link stops working at
   * once, and anything submitted through it is discarded.
   */
  async resend(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<InvitationDeliveryResponse> {
    const current = await this.prisma.adminInvitation.findUnique({
      where: { id },
      select: { email: true, tokenHash: true, status: true, expiresAt: true },
    });
    if (!current) throw invitationNotFound();
    if (current.status !== 'PENDING' || current.expiresAt <= now) {
      throw await this.explainUnusable(id, now);
    }
    await this.assertEmailUnregistered(current.email);

    const token = generateSecureToken();
    const expiresAt = new Date(now.getTime() + INVITATION_TTL_MS);
    await this.prisma.$transaction(async (tx) => {
      // Matching the old hash means that of two concurrent resends only one
      // succeeds, so no email is ever sent with an already dead link.
      const { count } = await tx.adminInvitation.updateMany({
        where: { id, tokenHash: current.tokenHash, ...usable(now) },
        data: {
          tokenHash: hashSecureToken(token),
          expiresAt,
          emailSentAt: null,
        },
      });
      if (count !== 1) throw invitationChanged();
      await tx.adminInvitationEnrollment.deleteMany({
        where: { invitationId: id },
      });
      await this.audit.record(tx, {
        action: 'ADMIN_INVITATION_RESENT',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: { expiresAt: expiresAt.toISOString() },
      });
    });
    this.logger.log(`Admin invitation ${id} resent by user ${actor.userId}`);
    return this.deliver(await this.get(id, now), token);
  }

  /** Final: the link stops working at once and cannot be restored. */
  async revoke(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<InvitationView> {
    const revoked = await this.prisma.$transaction(async (tx) => {
      const { count } = await tx.adminInvitation.updateMany({
        where: { id, ...usable(now) },
        data: { status: 'REVOKED', revokedAt: now },
      });
      if (count !== 1) return false;
      await tx.adminInvitationEnrollment.deleteMany({
        where: { invitationId: id },
      });
      await this.audit.record(tx, {
        action: 'ADMIN_INVITATION_REVOKED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: {},
      });
      return true;
    });
    if (!revoked) throw await this.explainUnusable(id, now);
    this.logger.log(`Admin invitation ${id} revoked by user ${actor.userId}`);
    return this.get(id, now);
  }

  private async insert(
    email: string,
    actor: AuditActor,
    token: string,
    now: Date,
  ): Promise<InvitationView> {
    try {
      return await this.prisma.$transaction(async (tx) => {
        await expireOverdue(tx, { email }, now);
        const invitation = await tx.adminInvitation.create({
          data: {
            email,
            invitedById: actor.userId,
            tokenHash: hashSecureToken(token),
            expiresAt: new Date(now.getTime() + INVITATION_TTL_MS),
          },
          select: invitationSelect,
        });
        await this.audit.record(tx, {
          action: 'ADMIN_INVITATION_CREATED',
          actorUserId: actor.userId,
          targetId: invitation.id,
          origin: actor,
          metadata: { expiresAt: invitation.expiresAt.toISOString() },
        });
        return invitation;
      });
    } catch (error) {
      // The race-safe check: a partial unique index on pending emails.
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw invitationAlreadyPending();
      }
      throw error;
    }
  }

  /** Acceptance checks again: someone may register this email in the meantime. */
  private async assertEmailUnregistered(email: string): Promise<void> {
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (user) throw emailAlreadyRegistered();
  }

  private async explainUnusable(id: string, now: Date): Promise<Error> {
    await this.prisma.$transaction((tx) => expireOverdue(tx, { id }, now));
    const { status } = await this.get(id, now);
    return status === 'EXPIRED' ? invitationExpired() : invitationNotPending();
  }

  /**
   * Emails the link and reports what really happened. A failure leaves the
   * invitation pending, so it can be resent.
   */
  private async deliver(
    invitation: InvitationView,
    token: string,
  ): Promise<InvitationDeliveryResponse> {
    try {
      await this.mailer.sendAdminInvitation({
        to: invitation.email,
        acceptanceUrl: buildTokenUrl(this.acceptancePageUrl, token),
        expiresAt: invitation.expiresAt,
      });
    } catch (error) {
      // Only the error's name: a provider's message can quote the email,
      // which contains the link.
      this.logger.error(
        `Failed to send admin invitation ${invitation.id}: ${
          error instanceof Error ? error.name : 'unknown error'
        }`,
      );
      return { invitation, emailDelivery: 'FAILED' };
    }
    if (!this.mailer.delivers) {
      return { invitation, emailDelivery: 'SIMULATED' };
    }

    const emailSentAt = new Date();
    try {
      await this.prisma.adminInvitation.updateMany({
        where: { id: invitation.id, tokenHash: hashSecureToken(token) },
        data: { emailSentAt },
      });
    } catch {
      // The email is on its way, so the request must not fail now.
      this.logger.error(
        `Could not record the email for admin invitation ${invitation.id}`,
      );
    }
    return {
      invitation: { ...invitation, emailSentAt },
      emailDelivery: 'SENT',
    };
  }
}

const isOverdue = (
  { status, expiresAt }: Pick<InvitationView, 'status' | 'expiresAt'>,
  now: Date,
): boolean => status === 'PENDING' && expiresAt <= now;

/** Reads never write, so an overdue row is reported as what it really is. */
const withCurrentStatus = (row: InvitationView, now: Date): InvitationView =>
  isOverdue(row, now) ? { ...row, status: AdminInvitationStatus.EXPIRED } : row;

const statusFilter = (
  status: AdminInvitationStatus,
  now: Date,
): Prisma.AdminInvitationWhereInput => {
  if (status === 'PENDING') return usable(now);
  if (status === 'EXPIRED') {
    return {
      OR: [{ status }, { status: 'PENDING', expiresAt: { lte: now } }],
    };
  }
  return { status };
};
