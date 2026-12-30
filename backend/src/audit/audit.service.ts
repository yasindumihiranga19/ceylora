import { Injectable, Logger } from '@nestjs/common';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  AUDIT_EVENTS,
  type AuditEvent,
  type DeniedAction,
} from './audit-events.js';
import {
  safeIpAddress,
  safeUserAgent,
  TARGET_ID_PATTERN,
} from './audit-sanitizer.js';

/**
 * The only writer of the audit log. There is deliberately no way to change or
 * remove a record here, and the database refuses it as well.
 */
@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Records something that happened, inside the transaction that does it: both
   * are saved or neither is. A failure here must therefore not be caught.
   */
  async record(
    tx: Pick<Prisma.TransactionClient, 'auditLog'>,
    event: AuditEvent,
  ): Promise<void> {
    await tx.auditLog.create({ data: toRow(event), select: { id: true } });
  }

  /**
   * Records a refusal. Nothing was changed, so there is no transaction to
   * join, and a failure is logged instead of thrown: the request must be
   * refused either way.
   */
  async recordDenial(event: AuditEvent<DeniedAction>): Promise<void> {
    try {
      await this.record(this.prisma, event);
    } catch (error) {
      // Only the error's type and code: its message can quote values.
      const { name, code } = error as { name?: string; code?: string };
      this.logger.error(
        `Audit record lost: ${event.action} by user ${event.actorUserId} on ${event.targetId} (${name ?? 'unknown'}, code ${code ?? 'none'})`,
      );
    }
  }
}

function toRow(event: AuditEvent): Prisma.AuditLogCreateInput {
  const { target, result, metadata } = AUDIT_EVENTS[event.action];
  const checked = metadata.safeParse(event.metadata);
  if (!checked.success) {
    // Fields only, never values: an unexpected value may be a secret.
    const fields = checked.error.issues.map(
      (issue) => issue.path.join('.') || issue.code,
    );
    throw new Error(
      `Invalid audit metadata for ${event.action}: ${fields.join(', ')}`,
    );
  }
  if (event.targetId !== null && !TARGET_ID_PATTERN.test(event.targetId)) {
    throw new Error(`Invalid audit target for ${event.action}`);
  }
  return {
    actorUserId: event.actorUserId,
    action: event.action,
    targetType: target,
    targetId: event.targetId,
    result,
    ipAddress: safeIpAddress(event.origin.ipAddress),
    userAgent: safeUserAgent(event.origin.userAgent),
    metadata: checked.data,
  };
}
