import { Injectable, Logger } from '@nestjs/common';
import type { RequestOrigin } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { canResetPassword } from './customer-eligibility.js';
import { lockUser } from './lock-user.js';

/** Anyone can trigger this email, so one account gets at most one a day. */
export const REGISTRATION_NOTICE_COOLDOWN_MS = 24 * 60 * 60 * 1000;

/**
 * Tells the owner of an account that someone tried to register their address
 * again. Changes nothing about the account.
 */
@Injectable()
export class RegistrationNoticeService {
  private readonly logger = new Logger(RegistrationNoticeService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly mailer: Mailer,
  ) {}

  /**
   * Call without awaiting, so the response cannot show whether the account
   * exists. It therefore never rejects.
   */
  async notify(email: string, origin: RequestOrigin): Promise<void> {
    try {
      // Only someone who can act on the advice: not disabled accounts or admins.
      const user = await this.prisma.user.findFirst({
        where: { email, ...canResetPassword },
        select: { id: true, email: true },
      });
      if (!user || !(await this.claim(user.id, origin))) return;
      await this.mailer.sendRegistrationNotice({ to: user.email });
    } catch (error) {
      // Only the error's name and code: its message can quote the address.
      const { name, code } = (error ?? {}) as { name?: string; code?: string };
      this.logger.error(
        `Failed to send a registration notice: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
      );
    }
  }

  /**
   * Records the notice unless one was recorded recently. The audit log is the
   * limit's storage, so it holds across restarts and instances. A notice that
   * then fails to send still counts.
   */
  private claim(
    userId: string,
    origin: RequestOrigin,
    now = new Date(),
  ): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      // Requests for one account run in turn, so the limit cannot be raced.
      await lockUser(tx, userId);
      const recent = await tx.auditLog.findFirst({
        where: {
          targetType: 'USER',
          targetId: userId,
          action: 'CUSTOMER_REGISTRATION_NOTICE_REQUESTED',
          createdAt: {
            gt: new Date(now.getTime() - REGISTRATION_NOTICE_COOLDOWN_MS),
          },
        },
        select: { id: true },
      });
      if (recent) return false;

      await this.audit.record(tx, {
        action: 'CUSTOMER_REGISTRATION_NOTICE_REQUESTED',
        actorUserId: null,
        targetId: userId,
        origin,
        metadata: {},
      });
      return true;
    });
  }
}
