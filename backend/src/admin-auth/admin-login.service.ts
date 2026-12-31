import { Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import {
  adminEligibility,
  type AdminEligibility,
  type AdminRole,
} from '../auth/admin-eligibility.js';
import {
  type AuthenticatedUser,
  type AuthResult,
  AuthService,
  emailNotVerified,
  INVALID_CREDENTIALS,
  type LoginResponse,
} from '../auth/auth.service.js';
import { eligibilitySelect } from '../auth/customer-eligibility.js';
import type { LoginDto } from '../auth/dto/login.dto.js';
import { generateSecureToken, hashSecureToken } from '../auth/secure-token.js';
import {
  type IssuedRefreshToken,
  type SessionMetadata,
  SessionService,
} from '../auth/session.service.js';
import { TokenService } from '../auth/token.service.js';
import { MfaMethod, type Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  invalidChallenge,
  mfaAlreadyEnrolled,
  mfaNotEnrolled,
} from './mfa-errors.js';
import { type MfaSetup, MfaService } from './mfa.service.js';

export const CHALLENGE_TTL_SECONDS = 5 * 60;

/** The password step's result. It grants nothing except the MFA step. */
export interface AdminChallengeResponse {
  status: 'MFA_REQUIRED' | 'MFA_ENROLLMENT_REQUIRED';
  challengeToken: string;
  /** Challenge lifetime in seconds. */
  expiresIn: number;
}

export interface ActivationResponse extends LoginResponse {
  /** Shown this once: only hashes are stored. */
  recoveryCodes: string[];
}

export interface RecoveryLoginResponse extends LoginResponse {
  recoveryCodesRemaining: number;
}

const challengeSelect = {
  id: true,
  expiresAt: true,
  consumedAt: true,
  user: {
    select: {
      ...eligibilitySelect,
      firstName: true,
      lastName: true,
      email: true,
      adminMfa: { select: { activatedAt: true } },
    },
  },
} as const satisfies Prisma.AdminLoginChallengeSelect;

type Challenge = Prisma.AdminLoginChallengeGetPayload<{
  select: typeof challengeSelect;
}> & { admin: Extract<AdminEligibility, { status: 'eligible' }> };

/**
 * Admin sign-in: password, then MFA, then a session. Nothing before the last
 * step issues an access or refresh token.
 */
@Injectable()
export class AdminLoginService {
  private readonly logger = new Logger(AdminLoginService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auth: AuthService,
    private readonly sessions: SessionService,
    private readonly tokens: TokenService,
    private readonly mfa: MfaService,
  ) {}

  /**
   * Checks the password and opens a challenge for the MFA step. Attempts are
   * limited together with the customer login; wrong codes by MfaService.
   */
  login(
    dto: LoginDto,
    knownDevice = false,
    now = new Date(),
  ): Promise<AdminChallengeResponse> {
    return this.auth.limitSignIn(dto, knownDevice, () =>
      this.openChallenge(dto, now),
    );
  }

  private async openChallenge(
    dto: LoginDto,
    now: Date,
  ): Promise<AdminChallengeResponse> {
    const user = await this.auth.verifyCredentials(dto);
    // Customers, disabled admins and wrong passwords are indistinguishable.
    if (!user) throw new UnauthorizedException(INVALID_CREDENTIALS);
    const { status } = adminEligibility(user);
    if (status === 'inactive' || status === 'not_admin') {
      throw new UnauthorizedException(INVALID_CREDENTIALS);
    }
    if (status === 'unverified') throw emailNotVerified();

    await this.auth.upgradeHashIfNeeded(user.account, dto.password);

    const challengeToken = generateSecureToken();
    await this.prisma.adminLoginChallenge.create({
      data: {
        userId: user.id,
        tokenHash: hashSecureToken(challengeToken),
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_SECONDS * 1000),
      },
      select: { id: true },
    });
    const mfa = await this.prisma.adminMfa.findUnique({
      where: { userId: user.id },
      select: { activatedAt: true },
    });
    return {
      status: mfa?.activatedAt ? 'MFA_REQUIRED' : 'MFA_ENROLLMENT_REQUIRED',
      challengeToken,
      expiresIn: CHALLENGE_TTL_SECONDS,
    };
  }

  /** First login only: returns the secret to add to an authenticator app. */
  async setup(challengeToken: string, now = new Date()): Promise<MfaSetup> {
    const { user } = await this.findChallenge(challengeToken, now);
    if (user.adminMfa?.activatedAt) throw mfaAlreadyEnrolled();
    return this.mfa.beginEnrollment(user.id, user.email);
  }

  /** Confirms the app works, turns MFA on and completes the login. */
  async activate(
    challengeToken: string,
    code: string,
    metadata: SessionMetadata,
    now = new Date(),
  ): Promise<AuthResult<ActivationResponse>> {
    const challenge = await this.findChallenge(challengeToken, now);
    const { login, proof } = await this.complete(
      challenge,
      MfaMethod.TOTP,
      metadata,
      now,
      (tx) => this.mfa.activate(tx, challenge.user.id, code, metadata, now),
    );
    this.logger.log(`MFA activated for user ${challenge.user.id}`);
    return { ...login, body: { ...login.body, recoveryCodes: proof } };
  }

  /** Completes the login with a code from the authenticator app. */
  async verify(
    challengeToken: string,
    code: string,
    metadata: SessionMetadata,
    now = new Date(),
  ): Promise<AuthResult<LoginResponse>> {
    const challenge = await this.findEnrolledChallenge(challengeToken, now);
    await this.mfa.reserveAttempt(challenge.user.id, metadata, now);
    const { login } = await this.complete(
      challenge,
      MfaMethod.TOTP,
      metadata,
      now,
      (tx) => this.mfa.acceptTotp(tx, challenge.user.id, code, now),
    );
    return login;
  }

  /** Completes the login with a one-time recovery code. */
  async recover(
    challengeToken: string,
    recoveryCode: string,
    metadata: SessionMetadata,
    now = new Date(),
  ): Promise<AuthResult<RecoveryLoginResponse>> {
    const challenge = await this.findEnrolledChallenge(challengeToken, now);
    await this.mfa.reserveAttempt(challenge.user.id, metadata, now);
    const { login, proof } = await this.complete(
      challenge,
      MfaMethod.RECOVERY_CODE,
      metadata,
      now,
      (tx) =>
        this.mfa.redeemRecoveryCode(
          tx,
          challenge.user.id,
          recoveryCode,
          metadata,
          now,
        ),
    );
    this.logger.warn(
      `Recovery code used by user ${challenge.user.id}: ${proof} left`,
    );
    return { ...login, body: { ...login.body, recoveryCodesRemaining: proof } };
  }

  private async findEnrolledChallenge(
    challengeToken: string,
    now: Date,
  ): Promise<Challenge> {
    const challenge = await this.findChallenge(challengeToken, now);
    if (!challenge.user.adminMfa?.activatedAt) throw mfaNotEnrolled();
    return challenge;
  }

  /** Re-checks the admin too: they may have been disabled since the password step. */
  private async findChallenge(
    challengeToken: string,
    now: Date,
  ): Promise<Challenge> {
    const challenge = await this.prisma.adminLoginChallenge.findUnique({
      where: { tokenHash: hashSecureToken(challengeToken) },
      select: challengeSelect,
    });
    if (!challenge || challenge.consumedAt || challenge.expiresAt <= now) {
      throw invalidChallenge();
    }
    const admin = adminEligibility(challenge.user);
    if (admin.status !== 'eligible') throw invalidChallenge();
    return { ...challenge, admin };
  }

  /**
   * Spends the challenge and the MFA proof and starts the session, all in one
   * transaction: if any part fails, none of it happened.
   */
  private async complete<TProof>(
    { id, user, admin }: Challenge,
    mfaMethod: MfaMethod,
    metadata: SessionMetadata,
    now: Date,
    prove: (tx: Prisma.TransactionClient) => Promise<TProof>,
  ): Promise<{ login: AuthResult<LoginResponse>; proof: TProof }> {
    const { proof, refresh } = await this.prisma.$transaction(async (tx) => {
      const { count } = await tx.adminLoginChallenge.updateMany({
        where: { id, consumedAt: null, expiresAt: { gt: now } },
        data: { consumedAt: now },
      });
      if (count !== 1) throw invalidChallenge();

      const proof = await prove(tx);
      const refresh = await this.openSession(
        tx,
        user.id,
        mfaMethod,
        metadata,
        now,
      );
      return { proof, refresh };
    });
    return {
      proof,
      login: await this.buildLogin({ ...user, role: admin.role }, refresh),
    };
  }

  /**
   * Starts an MFA session. Only for a transaction that has just accepted this
   * user's MFA proof.
   */
  async openSession(
    tx: Prisma.TransactionClient,
    userId: string,
    mfaMethod: MfaMethod,
    metadata: SessionMetadata,
    now: Date,
  ): Promise<IssuedRefreshToken> {
    const refresh = await this.sessions.create(userId, metadata, now, tx);
    await tx.adminSession.create({
      data: { sessionId: refresh.sessionId, mfaMethod, mfaVerifiedAt: now },
      select: { sessionId: true },
    });
    return refresh;
  }

  /** The login response for a session from openSession, once committed. */
  async buildLogin(
    user: AuthenticatedUser & { role: AdminRole },
    refresh: IssuedRefreshToken,
  ): Promise<AuthResult<LoginResponse>> {
    const access = await this.tokens.signAccessToken({
      sub: user.id,
      sid: refresh.sessionId,
      role: user.role,
      mfa: true,
    });
    return {
      body: {
        ...access,
        tokenType: 'Bearer',
        user: {
          id: user.id,
          firstName: user.firstName,
          lastName: user.lastName,
          email: user.email,
          role: user.role,
        },
      },
      refresh,
    };
  }
}
