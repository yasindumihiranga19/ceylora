import { Injectable, Logger } from '@nestjs/common';
import { toDataURL } from 'qrcode';
import type { AuditActor, RequestOrigin } from '../audit/audit-events.js';
import { AuditService } from '../audit/audit.service.js';
import { hashSecureToken } from '../auth/secure-token.js';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  invalidMfaCode,
  mfaAlreadyEnrolled,
  mfaLocked,
  mfaNotEnrolled,
} from './mfa-errors.js';
import { MfaSecretCipher } from './mfa-secret-cipher.js';
import {
  generateRecoveryCodes,
  groupByFour,
  normalizeRecoveryCode,
} from './recovery-codes.js';
import {
  buildOtpauthUri,
  encodeBase32,
  generateTotpSecret,
  matchTotpStep,
} from './totp.js';

/** Consecutive wrong codes, over any number of logins, before a lock. */
export const MAX_FAILED_ATTEMPTS = 5;
export const LOCK_MS = 15 * 60 * 1000;

export interface MfaSetup {
  /** PNG data URL: use directly as an <img> src. */
  qrCodeDataUrl: string;
  otpauthUri: string;
  /** For typing into the app when scanning is not possible. */
  manualEntryKey: string;
}

/**
 * Authenticator apps and recovery codes. Methods taking a transaction must
 * run in the one that grants access, so a code is spent if and only if it
 * achieved something.
 */
@Injectable()
export class MfaService {
  private readonly logger = new Logger(MfaService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly cipher: MfaSecretCipher,
    private readonly audit: AuditService,
  ) {}

  /**
   * Stores a new pending secret and returns it for display. May be repeated
   * until activation; an active secret is never replaced.
   */
  async beginEnrollment(userId: string, email: string): Promise<MfaSetup> {
    const { secretEncrypted, setup } = await this.createSecret(userId, email);

    const created = await this.prisma.adminMfa.createMany({
      data: [{ userId, secretEncrypted }],
      skipDuplicates: true,
    });
    if (created.count === 0) {
      const replaced = await this.prisma.adminMfa.updateMany({
        where: { userId, activatedAt: null },
        data: { secretEncrypted },
      });
      if (replaced.count === 0) throw mfaAlreadyEnrolled();
    }
    return setup;
  }

  /** A fresh secret, encrypted for this user id only, and how to display it. */
  async createSecret(
    userId: string,
    email: string,
  ): Promise<{ secretEncrypted: string; setup: MfaSetup }> {
    const secret = generateTotpSecret();
    const otpauthUri = buildOtpauthUri(secret, email);
    return {
      secretEncrypted: this.cipher.encrypt(secret, userId),
      setup: {
        qrCodeDataUrl: await toDataURL(otpauthUri),
        otpauthUri,
        manualEntryKey: groupByFour(encodeBase32(secret), ' '),
      },
    };
  }

  /** Turns MFA on once the app has produced a correct code. */
  async activate(
    tx: Prisma.TransactionClient,
    userId: string,
    code: string,
    origin: RequestOrigin,
    now: Date,
  ): Promise<string[]> {
    const mfa = await tx.adminMfa.findUnique({
      where: { userId },
      select: { secretEncrypted: true, activatedAt: true },
    });
    if (!mfa) throw mfaNotEnrolled();
    if (mfa.activatedAt) throw mfaAlreadyEnrolled();

    const step = this.matchStep(mfa.secretEncrypted, userId, code, now);
    // Only the secret that was just checked may become active.
    const { count } = await tx.adminMfa.updateMany({
      where: {
        userId,
        activatedAt: null,
        secretEncrypted: mfa.secretEncrypted,
      },
      data: { activatedAt: now, lastUsedStep: step },
    });
    if (count !== 1) throw invalidMfaCode();
    await this.audit.record(tx, {
      action: 'ADMIN_MFA_ACTIVATED',
      actorUserId: userId,
      targetId: userId,
      origin,
      metadata: {},
    });
    return this.replaceRecoveryCodes(tx, userId, now);
  }

  /**
   * Counts an attempt before the code is checked, and locks the account's MFA
   * at the limit. Commits on its own, so a failed login cannot undo it, and
   * parallel guesses cannot exceed the limit: they queue on the row lock.
   */
  async reserveAttempt(
    userId: string,
    origin: RequestOrigin,
    now: Date,
  ): Promise<void> {
    const allowed = await this.prisma.$transaction(async (tx) => {
      const { count } = await tx.adminMfa.updateMany({
        where: {
          userId,
          activatedAt: { not: null },
          OR: [{ lockedUntil: null }, { lockedUntil: { lte: now } }],
        },
        data: { failedAttempts: { increment: 1 } },
      });
      if (count !== 1) return false;

      const { failedAttempts } = await tx.adminMfa.findUniqueOrThrow({
        where: { userId },
        select: { failedAttempts: true },
      });
      if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
        // This attempt still proceeds; if it succeeds, it lifts the lock.
        await tx.adminMfa.updateMany({
          where: { userId },
          data: {
            failedAttempts: 0,
            lockedUntil: new Date(now.getTime() + LOCK_MS),
          },
        });
        await this.audit.record(tx, {
          action: 'ADMIN_MFA_LIMIT_REACHED',
          actorUserId: userId,
          targetId: userId,
          origin,
          metadata: { attempts: failedAttempts },
        });
        this.logger.warn(`MFA attempt limit reached for user ${userId}`);
      }
      return true;
    });
    if (!allowed) throw mfaLocked();
  }

  /** Spends a TOTP code. A code, or any older one, works only once. */
  async acceptTotp(
    tx: Prisma.TransactionClient,
    userId: string,
    code: string,
    now: Date,
  ): Promise<void> {
    const mfa = await tx.adminMfa.findUnique({
      where: { userId },
      select: { secretEncrypted: true, activatedAt: true },
    });
    if (!mfa?.activatedAt) throw mfaNotEnrolled();

    const step = this.matchStep(mfa.secretEncrypted, userId, code, now);
    // Atomic: of two requests with the same code, only one advances the step.
    const { count } = await tx.adminMfa.updateMany({
      where: {
        userId,
        // Not if the authenticator was replaced since the code was checked.
        secretEncrypted: mfa.secretEncrypted,
        OR: [{ lastUsedStep: null }, { lastUsedStep: { lt: step } }],
      },
      data: { lastUsedStep: step, failedAttempts: 0, lockedUntil: null },
    });
    if (count !== 1) throw invalidMfaCode();
  }

  /** Spends a recovery code. Returns how many are left. */
  async redeemRecoveryCode(
    tx: Prisma.TransactionClient,
    userId: string,
    code: string,
    origin: RequestOrigin,
    now: Date,
  ): Promise<number> {
    // Atomic: a concurrent request waits on the row lock, re-checks used_at
    // and matches nothing.
    const { count } = await tx.mfaRecoveryCode.updateMany({
      where: {
        userId,
        codeHash: hashSecureToken(normalizeRecoveryCode(code)),
        usedAt: null,
        revokedAt: null,
      },
      data: { usedAt: now },
    });
    if (count !== 1) throw invalidMfaCode();

    await tx.adminMfa.updateMany({
      where: { userId },
      data: { failedAttempts: 0, lockedUntil: null },
    });
    const remaining = await tx.mfaRecoveryCode.count({
      where: { userId, usedAt: null, revokedAt: null },
    });
    await this.audit.record(tx, {
      action: 'ADMIN_RECOVERY_CODE_USED',
      actorUserId: userId,
      targetId: userId,
      origin,
      metadata: { remaining },
    });
    return remaining;
  }

  /** Requires a fresh TOTP code: neither a session nor a recovery code is enough. */
  async regenerateRecoveryCodes(
    actor: AuditActor,
    code: string,
    now = new Date(),
  ): Promise<string[]> {
    const { userId } = actor;
    await this.reserveAttempt(userId, actor, now);
    const codes = await this.prisma.$transaction(async (tx) => {
      // Also locks the MFA row, so concurrent regenerations run in turn.
      await this.acceptTotp(tx, userId, code, now);
      await this.audit.record(tx, {
        action: 'ADMIN_RECOVERY_CODES_REGENERATED',
        actorUserId: userId,
        targetId: userId,
        origin: actor,
        metadata: {},
      });
      return this.replaceRecoveryCodes(tx, userId, now);
    });
    this.logger.log(`Recovery codes regenerated for user ${userId}`);
    return codes;
  }

  private async replaceRecoveryCodes(
    tx: Prisma.TransactionClient,
    userId: string,
    now: Date,
  ): Promise<string[]> {
    await tx.mfaRecoveryCode.updateMany({
      where: { userId, usedAt: null, revokedAt: null },
      data: { revokedAt: now },
    });
    const codes = generateRecoveryCodes();
    await tx.mfaRecoveryCode.createMany({
      data: codes.map((code) => ({
        userId,
        // 80 random bits per code: a fast hash cannot be brute-forced, and it
        // allows redemption by one atomic, indexed update.
        codeHash: hashSecureToken(normalizeRecoveryCode(code)),
      })),
    });
    return codes;
  }

  private matchStep(
    secretEncrypted: string,
    userId: string,
    code: string,
    now: Date,
  ): number {
    const secret = this.cipher.decrypt(secretEncrypted, userId);
    const step = matchTotpStep(secret, code, now);
    if (step === null) throw invalidMfaCode();
    return step;
  }
}
