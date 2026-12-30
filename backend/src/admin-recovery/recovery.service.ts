import {
  HttpException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { verify } from 'argon2';
import { type MfaSetup, MfaService } from '../admin-auth/mfa.service.js';
import {
  generateRecoveryKey,
  normalizeRecoveryCode,
} from '../admin-auth/recovery-codes.js';
import type { RecoveryDenialReason } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { adminEligibility } from '../auth/admin-eligibility.js';
import { eligibilitySelect } from '../auth/customer-eligibility.js';
import { hashSecureToken } from '../auth/secure-token.js';
import { assertDatabase, CommandError } from '../cli/command.js';
import { AuthProvider, Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/** Held in memory only, until the new authenticator's code is correct. */
export interface PendingRecovery {
  /** Links the audit records to the written record. */
  caseId: string;
  userId: string;
  /** Of the key that authorized this: spent when the recovery completes. */
  keyHash: string;
  secretEncrypted: string;
  setup: MfaSetup;
}

export interface RecoveryResult {
  recoveryCodes: string[];
  /** Replaces the one just used. */
  recoveryKey: string;
}

const seniorSelect = {
  ...eligibilitySelect,
  adminMfa: { select: { activatedAt: true } },
} as const satisfies Prisma.UserSelect;

type Senior = Prisma.UserGetPayload<{ select: typeof seniorSelect }>;

/** Active, verified, a senior admin, and with MFA on. */
const isWorkingSenior = (user: Senior | null): boolean => {
  if (!user?.adminMfa?.activatedAt) return false;
  const admin = adminEligibility(user);
  return (
    admin.status === 'eligible' && admin.role === RoleName.SENIOR_SUPER_ADMIN
  );
};

const hashKey = (recoveryKey: string): string =>
  hashSecureToken(normalizeRecoveryCode(recoveryKey));

/**
 * Replaces the authenticator of a Senior Admin who lost it. What authorizes
 * this is a recovery key that they created earlier, while they could still sign
 * in, and kept offline. Used by the command line only, with the database
 * owner's connection: see docs/senior-admin-recovery.md.
 */
@Injectable()
export class RecoveryService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly mfa: MfaService,
    private readonly audit: AuditService,
  ) {}

  assertDatabase(expected: string): Promise<void> {
    return assertDatabase(this.prisma, expected);
  }

  /** The running application's credentials must not be enough. */
  async assertDatabaseOwner(): Promise<void> {
    const [{ owner }] = await this.prisma.$queryRaw<{ owner: boolean }[]>`
      SELECT pg_has_role(relowner, 'MEMBER') AS owner
      FROM pg_class WHERE oid = 'admin_mfa'::regclass`;
    if (!owner) {
      throw new CommandError(
        'This command needs the connection of the database owner.',
      );
    }
  }

  /** The id of a working senior admin with this password, or null. */
  async authenticate(email: string, password: string): Promise<string | null> {
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: {
        ...seniorSelect,
        accounts: {
          where: { provider: AuthProvider.EMAIL },
          select: { passwordHash: true },
        },
      },
    });
    if (!user || !isWorkingSenior(user)) return null;
    const passwordHash = user.accounts[0]?.passwordHash;
    if (passwordHash && (await verify(passwordHash, password))) return user.id;
    await this.recordDenial(user.id, 'WRONG_PASSWORD');
    return null;
  }

  /**
   * Issues a recovery key, replacing any earlier one. Needs a fresh code from
   * the working authenticator: a password alone must not be able to prepare a
   * way around MFA. Returns null if the code was wrong.
   */
  async issueKey(
    userId: string,
    code: string,
    now = new Date(),
  ): Promise<string | null> {
    return nullIfWrongCode(async () => {
      await this.mfa.reserveAttempt(userId, {}, now);
      return this.prisma.$transaction(async (tx) => {
        await this.mfa.acceptTotp(tx, userId, code, now);
        await this.assertStillSenior(tx, userId);
        const recoveryKey = generateRecoveryKey();
        const data = { keyHash: hashKey(recoveryKey), createdAt: now };
        await tx.adminRecoveryKey.upsert({
          where: { userId },
          create: { userId, ...data },
          update: data,
          select: { userId: true },
        });
        await this.recordKeyIssued(tx, userId);
        return recoveryKey;
      });
    });
  }

  /**
   * Checks the offline key and records the attempt before any secret is shown.
   * Changes nothing else. Returns null if the key is not the current one.
   */
  async begin(
    caseId: string,
    userId: string,
    email: string,
    recoveryKey: string,
  ): Promise<PendingRecovery | null> {
    const keyHash = hashKey(recoveryKey);
    const stored = await this.prisma.adminRecoveryKey.findUnique({
      where: { userId },
      select: { keyHash: true },
    });
    if (stored?.keyHash !== keyHash) {
      await this.recordDenial(
        userId,
        stored ? 'WRONG_RECOVERY_KEY' : 'NO_RECOVERY_KEY',
      );
      return null;
    }
    await this.audit.record(this.prisma, {
      action: 'SENIOR_ADMIN_RECOVERY_STARTED',
      actorUserId: null,
      targetId: userId,
      origin: {},
      metadata: { caseId },
    });
    const secret = await this.mfa.createSecret(userId, email);
    return { caseId, userId, keyHash, ...secret };
  }

  /**
   * Replaces the authenticator, the recovery codes and the recovery key, and
   * ends every session, all or nothing. MFA is never off: the old authenticator
   * stays until the new one is proven. Returns null if the code was wrong.
   */
  async complete(
    { caseId, userId, keyHash, secretEncrypted }: PendingRecovery,
    code: string,
    now = new Date(),
  ): Promise<RecoveryResult | null> {
    return nullIfWrongCode(() =>
      this.prisma.$transaction(async (tx) => {
        // The same lock order as a login (challenge, MFA, session), so one in
        // progress either finishes first and is revoked, or fails.
        await tx.adminLoginChallenge.updateMany({
          where: { userId, consumedAt: null },
          data: { consumedAt: now },
        });
        await tx.adminMfa.updateMany({
          where: { userId },
          data: {
            secretEncrypted,
            activatedAt: null,
            lastUsedStep: null,
            failedAttempts: 0,
            lockedUntil: null,
          },
        });
        // Atomic: of two recoveries with the same key, only one spends it.
        const recoveryKey = generateRecoveryKey();
        const { count } = await tx.adminRecoveryKey.updateMany({
          where: { userId, keyHash },
          data: { keyHash: hashKey(recoveryKey), createdAt: now },
        });
        if (count !== 1) throw changedMeanwhile();
        const { count: sessionsRevoked } = await tx.session.updateMany({
          where: { userId, revokedAt: null },
          data: { revokedAt: now },
        });
        await this.audit.record(tx, {
          action: 'SENIOR_ADMIN_MFA_RECOVERED',
          actorUserId: null,
          targetId: userId,
          origin: {},
          metadata: { caseId, sessionsRevoked },
        });
        await this.recordKeyIssued(tx, userId);
        // Checks the new code, turns MFA on and replaces the recovery codes.
        const recoveryCodes = await this.mfa.activate(
          tx,
          userId,
          code,
          {},
          now,
        );
        await this.assertStillSenior(tx, userId);
        return { recoveryCodes, recoveryKey };
      }),
    );
  }

  recordDenial(userId: string, reason: RecoveryDenialReason): Promise<void> {
    return this.audit.recordDenial({
      action: 'SENIOR_ADMIN_RECOVERY_DENIED',
      actorUserId: null,
      targetId: userId,
      origin: {},
      metadata: { reason },
    });
  }

  private recordKeyIssued(
    tx: Prisma.TransactionClient,
    userId: string,
  ): Promise<void> {
    return this.audit.record(tx, {
      action: 'SENIOR_ADMIN_RECOVERY_KEY_ISSUED',
      actorUserId: null,
      targetId: userId,
      origin: {},
      metadata: {},
    });
  }

  private async assertStillSenior(
    tx: Prisma.TransactionClient,
    id: string,
  ): Promise<void> {
    const user = await tx.user.findUnique({
      where: { id },
      select: seniorSelect,
    });
    if (!isWorkingSenior(user)) throw changedMeanwhile();
  }
}

const changedMeanwhile = () =>
  new CommandError('The account changed meanwhile. Nothing was saved.');

/** Turns the login's errors into what a command can show. */
async function nullIfWrongCode<T>(run: () => Promise<T>): Promise<T | null> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof UnauthorizedException) return null;
    if (error instanceof HttpException && error.getStatus() === 429) {
      throw new CommandError(
        'Too many wrong codes: this account is locked for up to 15 minutes.',
      );
    }
    throw error;
  }
}
