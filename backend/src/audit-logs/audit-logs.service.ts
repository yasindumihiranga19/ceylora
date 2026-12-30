import { Injectable, NotFoundException } from '@nestjs/common';
import { readableMetadata } from '../audit/audit-events.js';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { encodeCursor, type ListAuditLogsDto } from './audit-logs.dto.js';

const auditSelect = {
  id: true,
  actorUserId: true,
  action: true,
  targetType: true,
  targetId: true,
  result: true,
  ipAddress: true,
  userAgent: true,
  metadata: true,
  createdAt: true,
} as const satisfies Prisma.AuditLogSelect;

type AuditRow = Prisma.AuditLogGetPayload<{ select: typeof auditSelect }>;

export type AuditLogView = Omit<AuditRow, 'metadata'> & {
  metadata: Record<string, unknown>;
};

export interface AuditLogPage {
  items: AuditLogView[];
  /** Pass as `cursor` for the next page; null on the last one. */
  nextCursor: string | null;
}

/** Reading only. Access is enforced by the controller. */
@Injectable()
export class AuditLogsService {
  constructor(private readonly prisma: PrismaService) {}

  /**
   * Newest first. Pages continue from a record instead of an offset, and no
   * total is counted, so a page costs the same however long the log grows.
   */
  async list(query: ListAuditLogsDto): Promise<AuditLogPage> {
    const { pageSize, cursor, from, to, ...filters } = query;
    const rows = await this.prisma.auditLog.findMany({
      where: {
        ...filters,
        createdAt: { gte: from, lt: to, lte: cursor?.createdAt },
        ...(cursor && {
          OR: [
            { createdAt: { lt: cursor.createdAt } },
            { id: { lt: cursor.id } },
          ],
        }),
      },
      select: auditSelect,
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      // One extra shows whether there is another page.
      take: pageSize + 1,
    });
    const items = rows.slice(0, pageSize).map(toView);
    const last = items.at(-1);
    return {
      items,
      nextCursor: last && rows.length > pageSize ? encodeCursor(last) : null,
    };
  }

  async get(id: string): Promise<AuditLogView> {
    const row = await this.prisma.auditLog.findUnique({
      where: { id },
      select: auditSelect,
    });
    if (!row) {
      throw new NotFoundException({
        statusCode: 404,
        error: 'Not Found',
        code: 'AUDIT_LOG_NOT_FOUND',
        message: 'Audit record not found',
      });
    }
    return toView(row);
  }
}

const toView = (row: AuditRow): AuditLogView => ({
  ...row,
  metadata: readableMetadata(row.action, row.metadata),
});
