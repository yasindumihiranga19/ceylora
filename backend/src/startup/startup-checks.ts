import { Injectable, type OnApplicationBootstrap } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  keyVersionOf,
  MfaSecretCipher,
} from '../admin-auth/mfa-secret-cipher.js';
import type { Env } from '../config/env.schema.js';
import { PrismaService } from '../prisma/prisma.service.js';

/** Refuses to serve requests with an unsafe or incomplete deployment. */
@Injectable()
export class StartupChecks implements OnApplicationBootstrap {
  constructor(
    private readonly prisma: PrismaService,
    private readonly cipher: MfaSecretCipher,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.assertMfaKeysWork();
    if (this.config.get('NODE_ENV', { infer: true }) === 'production') {
      await this.assertAuditLogProtected();
    }
  }

  /**
   * Catches a key that was removed or replaced while records still need it.
   * One damaged record does not stop the application: a key counts as wrong
   * only if it decrypts none of its records.
   */
  async assertMfaKeysWork(): Promise<void> {
    const active = await this.prisma.adminMfa.findMany({
      select: { userId: true, secretEncrypted: true },
    });
    const pending = await this.prisma.adminInvitationEnrollment.findMany({
      select: { accountId: true, secretEncrypted: true },
    });
    const works = new Map<string, boolean>();
    for (const { userId, secretEncrypted } of [
      ...active,
      ...pending.map((row) => ({ ...row, userId: row.accountId })),
    ]) {
      const version = keyVersionOf(secretEncrypted) ?? 'unknown';
      works.set(
        version,
        works.get(version) || this.decrypts(secretEncrypted, userId),
      );
    }
    const failing = [...works].filter(([, ok]) => !ok).map(([name]) => name);
    const wrong = failing.filter((v) => this.cipher.versions.includes(v));
    const missing = failing.filter((v) => !wrong.includes(v));
    if (missing.length > 0) {
      throw new Error(
        `Stored MFA secrets need encryption keys that are not configured: ${missing.join(', ')}`,
      );
    }
    if (wrong.length > 0) {
      throw new Error(
        `These MFA encryption keys decrypt none of their stored secrets: ${wrong.join(', ')} (docs/mfa-key-rotation.md)`,
      );
    }
  }

  /** The triggers do not stop a role that may remove or replace them. */
  async assertAuditLogProtected(): Promise<void> {
    const [{ unsafe, unguarded }] = await this.prisma.$queryRaw<
      { unsafe: boolean; unguarded: boolean }[]
    >`
      SELECT pg_has_role(relowner, 'MEMBER')
        OR has_any_column_privilege(oid, 'UPDATE')
        OR has_table_privilege(oid, 'DELETE')
        OR has_table_privilege(oid, 'TRUNCATE')
        OR has_table_privilege(oid, 'TRIGGER')
        OR EXISTS (
          SELECT FROM pg_proc
          WHERE proname = 'audit_logs_append_only'
            AND pg_has_role(proowner, 'MEMBER')
        ) AS unsafe,
        (
          SELECT count(*) FROM pg_trigger JOIN pg_proc ON pg_proc.oid = tgfoid
          WHERE tgrelid = pg_class.oid AND tgenabled IN ('O', 'A')
            AND tgname IN ('audit_logs_append_only_row', 'audit_logs_append_only_truncate')
            AND proname = 'audit_logs_append_only'
        ) < 2 AS unguarded
      FROM pg_class WHERE oid = 'audit_logs'::regclass`;
    if (unsafe) {
      throw new Error(
        'The database role can alter audit records: connect as the runtime role (docs/database-roles.md)',
      );
    }
    if (unguarded) {
      throw new Error(
        'The audit log triggers are missing, disabled or replaced (docs/database-roles.md)',
      );
    }
  }

  private decrypts(secretEncrypted: string, userId: string): boolean {
    try {
      this.cipher.decrypt(secretEncrypted, userId).fill(0);
      return true;
    } catch {
      return false;
    }
  }
}
