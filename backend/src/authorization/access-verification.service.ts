import { Injectable, Logger } from '@nestjs/common';
import { z } from 'zod';
import { isAdminRole } from '../auth/admin-eligibility.js';
import { type AccessTokenClaims, TokenService } from '../auth/token.service.js';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  accountDisabled,
  forbidden,
  mfaRequired,
  serviceUnavailable,
  sessionRevoked,
  unauthorized,
} from './authorization-errors.js';
import type { RequestUser } from './request-user.js';

const uuid = z.uuid();

/** The user, their current role and the one session the token names. */
const accessSelect = (sessionId: string) =>
  ({
    id: true,
    isActive: true,
    roles: { select: { role: { select: { name: true } } } },
    // Read through the user, so another user's session can never match.
    sessions: {
      where: { id: sessionId },
      select: { id: true, revokedAt: true, expiresAt: true },
    },
  }) as const satisfies Prisma.UserSelect;

/** Turns an access token into a user whose access is confirmed right now. */
@Injectable()
export class AccessVerificationService {
  private readonly logger = new Logger(AccessVerificationService.name);

  constructor(
    private readonly tokens: TokenService,
    private readonly prisma: PrismaService,
  ) {}

  async verify(accessToken: string, now = new Date()): Promise<RequestUser> {
    const claims = await this.verifyToken(accessToken);
    const user = await this.findUser(claims);

    if (!user) throw unauthorized();
    if (!user.isActive) throw accountDisabled(user.id);

    const session = user.sessions[0];
    if (!session) throw unauthorized();
    if (session.revokedAt) throw sessionRevoked();
    if (session.expiresAt <= now) throw unauthorized();

    // Each user holds at most one role (unique index on user_roles.user_id).
    // Registration always assigns it, so having none is a data fault: deny.
    const role = user.roles[0]?.role.name;
    if (!role) throw forbidden(user.id, 'NO_ROLE');
    // The signed claim records how this session began, which cannot go stale.
    // Without this, promoting a customer would hand their password-only
    // session admin access.
    if (isAdminRole(role) && !claims.mfa) throw mfaRequired(user.id);

    return { id: user.id, sessionId: session.id, role };
  }

  private async verifyToken(accessToken: string): Promise<AccessTokenClaims> {
    let claims: AccessTokenClaims;
    try {
      claims = await this.tokens.verifyAccessToken(accessToken);
    } catch {
      throw unauthorized();
    }
    // The database rejects malformed ids, which would look like an outage.
    if (
      !uuid.safeParse(claims.sub).success ||
      !uuid.safeParse(claims.sid).success
    ) {
      throw unauthorized();
    }
    return claims;
  }

  private async findUser({ sub, sid }: AccessTokenClaims) {
    try {
      return await this.prisma.user.findUnique({
        where: { id: sub },
        select: accessSelect(sid),
      });
    } catch (error) {
      // Access cannot be confirmed, so fail closed. Only the error's type and
      // code are logged: its message can contain connection details.
      const { name, code } = error as { name?: string; code?: string };
      this.logger.error(
        `Access check failed: database error (${name ?? 'unknown'}, code ${code ?? 'none'})`,
      );
      throw serviceUnavailable();
    }
  }
}
