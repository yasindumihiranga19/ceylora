import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import type { AuditActor } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { isCustomer } from '../auth/customer-eligibility.js';
import { optionalText } from '../auth/dto/fields.js';
import { lockUser } from '../auth/lock-user.js';
import { SessionService } from '../auth/session.service.js';
import { type Page, pageArgs, paginationFields } from '../common/pagination.js';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export const listCustomersSchema = z.strictObject({
  ...paginationFields,
  /**
   * Every word must appear in the name, or be the whole email or phone number.
   */
  search: optionalText('search', 100),
  status: z.enum(['active', 'inactive']).optional(),
});

export type ListCustomersDto = z.output<typeof listCustomersSchema>;

/** What the list shows: no contact details. */
const summarySelect = {
  id: true,
  firstName: true,
  lastName: true,
  isActive: true,
  isEmailVerified: true,
  createdAt: true,
} as const satisfies Prisma.UserSelect;

const detailSelect = {
  ...summarySelect,
  email: true,
  phoneNumber: true,
} as const satisfies Prisma.UserSelect;

export type CustomerSummary = Prisma.UserGetPayload<{
  select: typeof summarySelect;
}>;

export interface CustomerDetails extends Prisma.UserGetPayload<{
  select: typeof detailSelect;
}> {
  activeSessions: number;
  lastSignInAt: Date | null;
}

/** LIKE wildcards in the input, such as the "_" in many emails, are literal. */
const containing = (word: string) =>
  ({
    contains: word.replace(/[\\%_]/g, '\\$&'),
    mode: 'insensitive',
  }) as const;

const matching = ({
  search,
  status,
}: Pick<ListCustomersDto, 'search' | 'status'>): Prisma.UserWhereInput => ({
  ...isCustomer,
  isActive: status && status === 'active',
  AND: search?.split(/\s+/).map((word) => ({
    OR: [
      { firstName: containing(word) },
      { lastName: containing(word) },
      // Whole values only: matching parts would reveal the hidden ones.
      { email: word.toLowerCase() },
      { phoneNumber: word },
    ],
  })),
});

/** Admins' view of customer accounts. Admin accounts are never reachable here. */
@Injectable()
export class CustomerAccountsService {
  private readonly logger = new Logger(CustomerAccountsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
  ) {}

  async list(query: ListCustomersDto): Promise<Page<CustomerSummary>> {
    const { page, pageSize } = query;
    const where = matching(query);
    const [total, items] = await Promise.all([
      this.prisma.user.count({ where }),
      this.prisma.user.findMany({
        where,
        select: summarySelect,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        ...pageArgs(query),
      }),
    ]);
    return { items, total, page, pageSize };
  }

  /**
   * Opens a customer's details, which include their contact details, and
   * records who did. Nothing is returned if that cannot be recorded.
   */
  async view(id: string, actor: AuditActor): Promise<CustomerDetails> {
    const details = await this.find(id);
    await this.audit.record(this.prisma, {
      action: 'CUSTOMER_DETAILS_VIEWED',
      actorUserId: actor.userId,
      targetId: id,
      origin: actor,
      metadata: {},
    });
    return details;
  }

  private async find(id: string, now = new Date()): Promise<CustomerDetails> {
    const row = await this.prisma.user.findFirst({
      where: { id, ...isCustomer },
      select: {
        ...detailSelect,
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
      },
    });
    // An admin's id gets the same answer as an unknown one.
    if (!row) throw customerNotFound();
    const { sessions, _count, ...customer } = row;
    return {
      ...customer,
      activeSessions: _count.sessions,
      lastSignInAt: sessions[0]?.createdAt ?? null,
    };
  }

  /** Blocks sign-in and ends every session, together. Safe to repeat. */
  async deactivate(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<CustomerDetails> {
    await this.changeCustomer(id, async (tx) => {
      const changed = await this.setActive(tx, id, false);
      const sessionsRevoked = await this.sessions.revokeAll(id, now, tx);
      // Repeating it changes nothing, so it is not another event.
      if (!changed && sessionsRevoked === 0) return;
      await this.audit.record(tx, {
        action: 'CUSTOMER_ACCOUNT_DEACTIVATED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: { sessionsRevoked },
      });
    });
    this.logger.log(`Customer ${id} deactivated by user ${actor.userId}`);
    return this.find(id, now);
  }

  /** Allows sign-in again. Old sessions stay revoked: they must sign in anew. */
  async activate(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<CustomerDetails> {
    await this.changeCustomer(id, async (tx) => {
      if (!(await this.setActive(tx, id, true))) return;
      await this.audit.record(tx, {
        action: 'CUSTOMER_ACCOUNT_ACTIVATED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: {},
      });
    });
    this.logger.log(`Customer ${id} activated by user ${actor.userId}`);
    return this.find(id, now);
  }

  /** Signs a customer out everywhere. The account stays usable. */
  async revokeSessions(
    id: string,
    actor: AuditActor,
    now = new Date(),
  ): Promise<number> {
    const count = await this.changeCustomer(id, async (tx) => {
      const sessionsRevoked = await this.sessions.revokeAll(id, now, tx);
      await this.audit.record(tx, {
        action: 'CUSTOMER_SESSIONS_REVOKED',
        actorUserId: actor.userId,
        targetId: id,
        origin: actor,
        metadata: { sessionsRevoked },
      });
      return sessionsRevoked;
    });
    this.logger.log(
      `${count} sessions of customer ${id} revoked by user ${actor.userId}`,
    );
    return count;
  }

  /** Runs a change in one transaction, holding the user's lock, on a customer only. */
  private changeCustomer<T>(
    id: string,
    change: (tx: Prisma.TransactionClient) => Promise<T>,
  ): Promise<T> {
    return this.prisma.$transaction(async (tx) => {
      await lockUser(tx, id);
      const customer = await tx.user.findFirst({
        where: { id, ...isCustomer },
        select: { id: true },
      });
      if (!customer) throw customerNotFound();
      return change(tx);
    });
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
}

const customerNotFound = () =>
  new NotFoundException({
    statusCode: 404,
    error: 'Not Found',
    code: 'CUSTOMER_NOT_FOUND',
    message: 'Customer not found',
  });
