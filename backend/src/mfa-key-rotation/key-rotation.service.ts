import { Injectable } from '@nestjs/common';
import {
  keyVersionOf,
  MfaSecretCipher,
} from '../admin-auth/mfa-secret-cipher.js';
import { TOTP_SECRET_BYTES } from '../admin-auth/totp.js';
import { AuditService } from '../audit/audit.service.js';
import { assertDatabase } from '../cli/command.js';
import { PrismaService } from '../prisma/prisma.service.js';

interface StoredSecret {
  table: 'admin_mfa' | 'admin_invitation_enrollments';
  /** The row's own id: a user or an invitation. */
  id: string;
  /** The user id the secret is bound to. */
  userId: string;
  secretEncrypted: string;
}

export interface RotationStatus {
  activeVersion: string;
  /** Records per key version, such as { v1: 3 }. */
  byVersion: Record<string, number>;
  /** Records not yet encrypted with the active key. */
  outdated: number;
  /** "<table> <id>" of records that no configured key decrypts. */
  unreadable: string[];
}

/**
 * Moves stored TOTP secrets to the active key. Used by the command line only.
 * Each record commits on its own, together with its audit record, and stays
 * readable throughout: stopping at any point is safe, and running again
 * continues with what is left.
 */
@Injectable()
export class KeyRotationService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly cipher: MfaSecretCipher,
    private readonly audit: AuditService,
  ) {}

  assertDatabase(expected: string): Promise<void> {
    return assertDatabase(this.prisma, expected);
  }

  /** Decrypts every stored secret to prove it is readable. Changes nothing. */
  async inspect(): Promise<RotationStatus> {
    const byVersion: Record<string, number> = {};
    const unreadable: string[] = [];
    const secrets = await this.load();
    for (const stored of secrets) {
      const version = keyVersionOf(stored.secretEncrypted) ?? 'unknown';
      byVersion[version] = (byVersion[version] ?? 0) + 1;
      if (!this.isReadable(stored)) {
        unreadable.push(`${stored.table} ${stored.id}`);
      }
    }
    const { activeVersion } = this.cipher;
    const outdated = secrets.length - (byVersion[activeVersion] ?? 0);
    return { activeVersion, byVersion, outdated, unreadable };
  }

  /** Re-encrypts every outdated record. Returns how many were changed. */
  async rotate(): Promise<number> {
    let rotated = 0;
    for (const stored of await this.load()) {
      if (keyVersionOf(stored.secretEncrypted) === this.cipher.activeVersion) {
        continue;
      }
      if (await this.rotateOne(stored)) rotated++;
    }
    return rotated;
  }

  /** False if the record changed or disappeared since it was read. */
  private rotateOne(stored: StoredSecret): Promise<boolean> {
    const { id, userId, secretEncrypted } = stored;
    const data = {
      secretEncrypted: this.cipher.reencrypt(secretEncrypted, userId),
    };
    const event = {
      actorUserId: null,
      targetId: id,
      origin: {},
      metadata: {
        fromVersion: versionNumber(keyVersionOf(secretEncrypted)),
        toVersion: versionNumber(this.cipher.activeVersion),
      },
    };
    return this.prisma.$transaction(async (tx) => {
      // Only the value that was read is replaced, never a newer secret that
      // the application stored in the meantime.
      if (stored.table === 'admin_mfa') {
        const { count } = await tx.adminMfa.updateMany({
          where: { userId: id, secretEncrypted },
          data,
        });
        if (count !== 1) return false;
        await this.audit.record(tx, {
          action: 'ADMIN_MFA_KEY_ROTATED',
          ...event,
        });
        return true;
      }
      const { count } = await tx.adminInvitationEnrollment.updateMany({
        where: { invitationId: id, secretEncrypted },
        data,
      });
      if (count !== 1) return false;
      await this.audit.record(tx, {
        action: 'ADMIN_INVITATION_MFA_KEY_ROTATED',
        ...event,
      });
      return true;
    });
  }

  /** All at once: there is one per admin and one per unfinished invitation. */
  private async load(): Promise<StoredSecret[]> {
    const active = await this.prisma.adminMfa.findMany({
      select: { userId: true, secretEncrypted: true },
    });
    const pending = await this.prisma.adminInvitationEnrollment.findMany({
      select: { invitationId: true, accountId: true, secretEncrypted: true },
    });
    return [
      ...active.map(({ userId, secretEncrypted }) => ({
        table: 'admin_mfa' as const,
        id: userId,
        userId,
        secretEncrypted,
      })),
      ...pending.map(({ invitationId, accountId, secretEncrypted }) => ({
        table: 'admin_invitation_enrollments' as const,
        id: invitationId,
        userId: accountId,
        secretEncrypted,
      })),
    ];
  }

  private isReadable({ secretEncrypted, userId }: StoredSecret): boolean {
    try {
      const secret = this.cipher.decrypt(secretEncrypted, userId);
      const valid = secret.length === TOTP_SECRET_BYTES;
      secret.fill(0);
      return valid;
    } catch {
      return false;
    }
  }
}

const versionNumber = (version: string | null): number =>
  Number(version?.slice(1));
