import {
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { z } from 'zod';
import type { AuditActor, AuditEvent } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { type AdminRole, isAdminRole } from '../auth/admin-eligibility.js';
import { SessionService } from '../auth/session.service.js';
import {
  type Page,
  pageArgs,
  type Pagination,
  paginationFields,
} from '../common/pagination.js';
import { type Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export const listAdminsSchema = z.strictObject(paginationFields);

const ADMIN_ROLES: RoleName[] = [
  RoleName.SENIOR_SUPER_ADMIN,
  RoleName.JUNIOR_SUPER_ADMIN,
];
const holds = (...names: RoleName[]) =>
  ({
    roles: { some: { role: { name: { in: names } } } },
  }) satisfies Prisma.UserWhereInput;

const adminSelect = (now: Date) =>
  ({
    id: true,
    firstName: true,
    lastName: true,
    email: true,
    isActive: true,
    isEmailVerified: true,
    createdAt: true,
    roles: { select: { role: { select: { name: true } } } },
    adminMfa: { select: { activatedAt: true, lockedUntil: true } },
    sessions: {
      select: { createdAt: true },
      orderBy: { createdAt: 'desc' },
      take: 1,
    },
    _count: {
      select: {
        sessions: { where: { revokedAt: null, expiresAt: { gt: now } } },
      },
    },
  }) as const satisfies Prisma.UserSelect;

type AdminRow = Prisma.UserGetPayload<{
  select: ReturnType<typeof adminSelect>;
}>;

export interface AdminAccountView {
  id: string;
  firstName: string;
  lastName: string | null;
  email: string;
  role: AdminRole;
  isActive: boolean;
  isEmailVerified: boolean;
  mfaEnabled: boolean;
  /** Set only while too many wrong MFA codes keep the account locked. */
  mfaLockedUntil: Date | null;
  activeSessions: number;
  lastSignInAt: Date | null;
  createdAt: Date;
}

export interface AdminAccountDetails extends AdminAccountView {
  mfaActivatedAt: Date | null;
  recoveryCodesRemaining: number;
}

/**
 * Senior admins' view of admin accounts. Only junior admins can be changed:
 * no operation here can disable, downgrade or sign out a senior admin, so the
 * last active one can never be lost, even through concurrent requests.
 */
@Injectable()
export class AdminAccountsService {
  private readonly logger = new Logger(AdminAccountsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
  ) {}

  async list(
    pagination: Pagination,
    now = new Date(),
  ): Promise<Page<AdminAccountView>> {
    const where = holds(...ADMIN_ROLES);
    const [total, rows] = await Promise.all([
      this.prisma.user.count({ where }),
      this.prisma.user.findMany({
        where,
        select: adminSelect(now),
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        ...pageArgs(pagination),
      }),
    ]);
    return { items: rows.map((row) => toView(row, now)), total, ...pagination };
  }

  async get(id: string, now = new Date()): Promise<AdminAccountDetails> {
    const [row, recoveryCodesRemaining] = await Promise.all([
      this.prisma.user.findFirst({
        where: { id, ...holds(...ADMIN_ROLES) },
        select: adminSelect(now),
      }),
      this.prisma.mfaRecoveryCode.count({
        where: { userId: id, usedAt: null, revokedAt: null },
      }),
    ]);
    // A customer's id gets the same answer as an unknown one.
    if (!row) throw adminNotFound();
    return {
      ...toView(row, now),
      mfaActivatedAt: row.adminMfa?.activatedAt ?? null,
      recoveryCodesRemaining,
    };
  }

  /** Blocks sign-in and ends every session, together. Safe to repeat. */
  async deactivate(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<AdminAccountDetails> {
    await this.changeJunior(id, actor, 'DEACTIVATE', async (tx) => {
      const changed = await this.setActive(tx, id, false);
      const sessionsRevoked = await this.endSessions(tx, id, now);
      // Repeating it changes nothing, so it is not another event.
      if (!changed && sessionsRevoked === 0) return;
      await this.audit.record(tx, {
        action: 'ADMIN_ACCOUNT_DEACTIVATED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: { sessionsRevoked },
      });
    });
    this.logger.log(`Junior admin ${id} deactivated by user ${actor.userId}`);
    return this.get(id, now);
  }

  /** Allows sign-in again. Old sessions stay revoked: they must sign in anew. */
  async activate(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<AdminAccountDetails> {
    await this.changeJunior(id, actor, 'ACTIVATE', async (tx) => {
      if (!(await this.setActive(tx, id, true))) return;
      await this.audit.record(tx, {
        action: 'ADMIN_ACCOUNT_ACTIVATED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: {},
      });
    });
    this.logger.log(`Junior admin ${id} activated by user ${actor.userId}`);
    return this.get(id, now);
  }

  async revokeSessions(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<number> {
    const count = await this.changeJunior(
      id,
      actor,
      'REVOKE_SESSIONS',
      async (tx) => {
        const sessionsRevoked = await this.endSessions(tx, id, now);
        await this.audit.record(tx, {
          action: 'ADMIN_SESSIONS_REVOKED',
          actorUserId: actor.userId,
          targetId: id,
          origin: actor,
          metadata: { sessionsRevoked },
        });
        return sessionsRevoked;
      },
    );
    this.logger.log(
      `${count} sessions of junior admin ${id} revoked by user ${actor.userId}`,
    );
    return count;
  }

  /**
   * Runs a change in one transaction, on a junior admin only. An attempt on a
   * senior admin is refused and recorded.
   */
  private async changeJunior<T>(
    id: string,
    actor: AuditActor,
    operation: AuditEvent<'ADMIN_ACCOUNT_CHANGE_DENIED'>['metadata']['operation'],
    change: (tx: Prisma.TransactionClient) => Promise<T>,
  ): Promise<T> {
    try {
      return await this.prisma.$transaction(async (tx) => {
        await this.lockJunior(tx, id);
        return change(tx);
      });
    } catch (error) {
      if (error instanceof SeniorAdminProtected) {
        await this.audit.recordDenial({
          action: 'ADMIN_ACCOUNT_CHANGE_DENIED',
          actorUserId: actor.userId,
          targetId: id,
          origin: actor,
          metadata: { operation },
        });
      }
      throw error;
    }
  }

  /**
   * Locks the user's row until the transaction ends, so concurrent changes to
   * one account run in turn. The role is part of the write, so it cannot be raced.
   */
  private async lockJunior(
    tx: Prisma.TransactionClient,
    id: string,
  ): Promise<void> {
    const { count } = await tx.user.updateMany({
      where: { id, ...holds(RoleName.JUNIOR_SUPER_ADMIN) },
      data: { updatedAt: new Date() },
    });
    if (count === 1) return;
    const senior = await tx.user.findFirst({
      where: { id, ...holds(RoleName.SENIOR_SUPER_ADMIN) },
      select: { id: true },
    });
    throw senior ? new SeniorAdminProtected() : adminNotFound();
  }

  /** Returns whether anything changed. */
  private async setActive(
    tx: Prisma.TransactionClient,
    id: string,
    isActive: boolean,
  ): Promise<boolean> {
    const { count } = await tx.user.updateMany({
      where: { id, isActive: !isActive },
      data: { isActive },
    });
    return count === 1;
  }

  /**
   * Pending logins go first: that waits for a login completing right now, so
   * the session it creates is then revoked with the rest.
   */
  private async endSessions(
    tx: Prisma.TransactionClient,
    userId: string,
    now: Date,
  ): Promise<number> {
    await tx.adminLoginChallenge.updateMany({
      where: { userId, consumedAt: null },
      data: { consumedAt: now },
    });
    return this.sessions.revokeAll(userId, now, tx);
  }
}

function toView(row: AdminRow, now: Date): AdminAccountView {
  const role = row.roles[0]?.role.name;
  if (!isAdminRole(role)) throw adminNotFound();
  const lockedUntil = row.adminMfa?.lockedUntil ?? null;
  return {
    id: row.id,
    firstName: row.firstName,
    lastName: row.lastName,
    email: row.email,
    role,
    isActive: row.isActive,
    isEmailVerified: row.isEmailVerified,
    mfaEnabled: Boolean(row.adminMfa?.activatedAt),
    mfaLockedUntil: lockedUntil && lockedUntil > now ? lockedUntil : null,
    activeSessions: row._count.sessions,
    lastSignInAt: row.sessions[0]?.createdAt ?? null,
    createdAt: row.createdAt,
  };
}

const adminNotFound = () =>
  new NotFoundException({
    statusCode: 404,
    error: 'Not Found',
    code: 'ADMIN_NOT_FOUND',
    message: 'Admin account not found',
  });

class SeniorAdminProtected extends ForbiddenException {
  constructor() {
    super({
      statusCode: 403,
      error: 'Forbidden',
      code: 'SENIOR_ADMIN_PROTECTED',
      message: 'Senior admin accounts cannot be changed here',
    });
  }
}
