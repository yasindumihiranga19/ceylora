import { Injectable } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import { assertDatabase } from '../cli/command.js';
import { PrismaService } from '../prisma/prisma.service.js';

/** Small enough that each transaction stays short. */
export const PURGE_BATCH = 5000;

/**
 * Deletes audit records past their retention period. Used by the command line
 * only. The period is fixed at six months here and in the database trigger,
 * which refuses anything newer whatever this code asks for.
 */
@Injectable()
export class RetentionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  assertDatabase(expected: string): Promise<void> {
    return assertDatabase(this.prisma, expected);
  }

  /** What a purge would delete now. Changes nothing. */
  async preview(): Promise<{ cutoff: Date; expired: number }> {
    // The database's clock and calendar, as its trigger uses.
    const [{ cutoff }] = await this.prisma.$queryRaw<
      { cutoff: Date }[]
    >`SELECT now() - INTERVAL '6 months' AS cutoff`;
    const expired = await this.prisma.auditLog.count({
      where: { createdAt: { lt: cutoff } },
    });
    return { cutoff, expired };
  }

  /**
   * Deletes everything before the cutoff, oldest first. Each batch commits
   * together with a record of it, so an interrupted run is still accounted for.
   */
  async purge(cutoff: Date): Promise<number> {
    let total = 0;
    for (;;) {
      const deleted = await this.purgeBatch(cutoff.toISOString());
      total += deleted;
      if (deleted < PURGE_BATCH) return total;
    }
  }

  private purgeBatch(cutoff: string): Promise<number> {
    return this.prisma.$transaction(
      async (tx) => {
        // Lasts for this transaction only.
        await tx.$queryRaw`SELECT set_config('ceylora.audit_retention', 'on', true)`;
        const deleted = await tx.$executeRaw`
          DELETE FROM audit_logs WHERE id IN (
            SELECT id FROM audit_logs WHERE created_at < ${cutoff}::timestamptz
            ORDER BY created_at LIMIT ${PURGE_BATCH}
          )`;
        if (deleted > 0) {
          await this.audit.record(tx, {
            action: 'AUDIT_LOGS_PURGED',
            actorUserId: null,
            targetId: null,
            origin: {},
            metadata: { olderThan: cutoff, deleted },
          });
        }
        return deleted;
      },
      { timeout: 30_000 },
    );
  }
}
