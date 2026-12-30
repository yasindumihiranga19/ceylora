import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID } from 'node:crypto';
import type { Env } from '../config/env.schema.js';
import type { Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { adminEligibility } from './admin-eligibility.js';
import {
  checkCustomerEligibility,
  type EligibilityCandidate,
  eligibilitySelect,
} from './customer-eligibility.js';
import { generateSecureToken, hashSecureToken } from './secure-token.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

/** Refresh token format: "<sessionId>.<secret>". */
export const REFRESH_TOKEN_PATTERN = new RegExp(
  `^(${UUID})\\.([A-Za-z0-9_-]{43})$`,
);

export interface SessionMetadata {
  userAgent?: string;
  ipAddress?: string;
}

export interface IssuedRefreshToken {
  /** Raw "<sessionId>.<secret>": goes to the client, never to the database. */
  token: string;
  sessionId: string;
  expiresAt: Date;
}

export type RotationResult =
  | {
      status: 'rotated';
      refresh: IssuedRefreshToken;
      userId: string;
      role: RoleName;
      /** Whether this is an admin session, started with MFA. */
      mfa: boolean;
    }
  /** Unknown, malformed, revoked or expired. */
  | { status: 'invalid' }
  /** A superseded token for a live session: the session is now revoked. */
  | { status: 'reused' }
  /** The user may no longer hold a session: the session is now revoked. */
  | { status: 'ineligible' };

const parseRefreshToken = (
  raw: string,
): { sessionId: string; secret: string } | null => {
  const match = REFRESH_TOKEN_PATTERN.exec(raw);
  return match ? { sessionId: match[1], secret: match[2] } : null;
};

@Injectable()
export class SessionService {
  private readonly logger = new Logger(SessionService.name);
  private readonly ttlMs: number;

  constructor(
    private readonly prisma: PrismaService,
    config: ConfigService<Env, true>,
  ) {
    this.ttlMs = config.get('REFRESH_TOKEN_TTL_DAYS', { infer: true }) * DAY_MS;
  }

  /**
   * Starts a session whose lifetime is fixed from now. Pass a transaction
   * client to make it part of a larger all-or-nothing step.
   */
  async create(
    userId: string,
    metadata: SessionMetadata,
    now = new Date(),
    client: Pick<Prisma.TransactionClient, 'session'> = this.prisma,
  ): Promise<IssuedRefreshToken> {
    // The id is generated here so the token is known before the single insert.
    const sessionId = randomUUID();
    const secret = generateSecureToken();
    const expiresAt = new Date(now.getTime() + this.ttlMs);

    await client.session.create({
      data: {
        id: sessionId,
        userId,
        refreshTokenHash: hashSecureToken(secret),
        deviceInfo: metadata.userAgent?.slice(0, 255) || undefined,
        ipAddress: metadata.ipAddress?.slice(0, 45) || undefined,
        expiresAt,
      },
      select: { id: true },
    });

    return { token: `${sessionId}.${secret}`, sessionId, expiresAt };
  }

  /**
   * Exchanges a refresh token for a new one (strict rotation). Presenting a
   * token that has already been rotated revokes the whole session.
   */
  async rotate(raw: string, now = new Date()): Promise<RotationResult> {
    const parsed = parseRefreshToken(raw);
    if (!parsed) return { status: 'invalid' };
    const { sessionId, secret } = parsed;
    const newSecret = generateSecureToken();

    const result = await this.prisma.$transaction(
      async (tx): Promise<RotationResult> => {
        // Atomic compare-and-swap: only a request holding the current secret,
        // on a live session, can replace it. A concurrent request waits on the
        // row lock, re-checks this condition and matches nothing.
        const { count } = await tx.session.updateMany({
          where: {
            id: sessionId,
            refreshTokenHash: hashSecureToken(secret),
            revokedAt: null,
            expiresAt: { gt: now },
          },
          // expiresAt is deliberately untouched: the session ends 7 days after login.
          data: { refreshTokenHash: hashSecureToken(newSecret) },
        });

        if (count === 1) {
          const session = await tx.session.findUniqueOrThrow({
            where: { id: sessionId },
            select: { expiresAt: true, user: { select: eligibilitySelect } },
          });
          const mfa = await this.isMfaAdminSession(tx, sessionId, session.user);
          if (!mfa && checkCustomerEligibility(session.user) !== 'eligible') {
            await tx.session.update({
              where: { id: sessionId },
              data: { revokedAt: now },
            });
            return { status: 'ineligible' };
          }
          return {
            status: 'rotated',
            refresh: {
              token: `${sessionId}.${newSecret}`,
              sessionId,
              expiresAt: session.expiresAt,
            },
            userId: session.user.id,
            // Eligible implies exactly one role.
            role: session.user.roles[0].role.name,
            mfa,
          };
        }

        // The swap failed. If the session is still live, the secret was an
        // old one: treat it as stolen and revoke the session.
        const session = await tx.session.findUnique({
          where: { id: sessionId },
          select: { userId: true, revokedAt: true, expiresAt: true },
        });
        if (session && session.revokedAt === null && session.expiresAt > now) {
          await tx.session.update({
            where: { id: sessionId },
            data: { revokedAt: now },
          });
          this.logger.warn(
            `Refresh token reuse detected: session ${sessionId} of user ${session.userId} revoked`,
          );
          return { status: 'reused' };
        }
        return { status: 'invalid' };
      },
    );

    return result;
  }

  /**
   * An admin may keep only a session that began with MFA. A session opened as
   * a customer does not become an admin session if the user is promoted.
   */
  private async isMfaAdminSession(
    tx: Prisma.TransactionClient,
    sessionId: string,
    user: EligibilityCandidate,
  ): Promise<boolean> {
    if (adminEligibility(user).status !== 'eligible') return false;
    const adminSession = await tx.adminSession.findUnique({
      where: { sessionId },
      select: { sessionId: true },
    });
    return adminSession !== null;
  }

  /**
   * Revokes the session a refresh token belongs to (logout). Only the current
   * secret can do this. Returns whether a session was revoked.
   */
  async revoke(raw: string, now = new Date()): Promise<boolean> {
    const parsed = parseRefreshToken(raw);
    if (!parsed) return false;

    const { count } = await this.prisma.session.updateMany({
      where: {
        id: parsed.sessionId,
        refreshTokenHash: hashSecureToken(parsed.secret),
        revokedAt: null,
      },
      data: { revokedAt: now },
    });
    return count === 1;
  }

  /**
   * Revokes every live session of a user, for good. Returns how many. Access
   * tokens stop working too: each request checks its session.
   */
  async revokeAll(
    userId: string,
    now = new Date(),
    client: Pick<Prisma.TransactionClient, 'session'> = this.prisma,
  ): Promise<number> {
    const { count } = await client.session.updateMany({
      where: { userId, revokedAt: null, expiresAt: { gt: now } },
      data: { revokedAt: now },
    });
    return count;
  }
}
