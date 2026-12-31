import {
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { needsRehash, verify } from 'argon2';
import type { RequestOrigin } from '../audit/audit-events.js';
import { AuthProvider, Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  checkCustomerEligibility,
  eligibilitySelect,
} from './customer-eligibility.js';
import type { LoginDto } from './dto/login.dto.js';
import type { RegisterDto } from './dto/register.dto.js';
import { EmailVerificationService } from './email-verification.service.js';
import { lockUser } from './lock-user.js';
import { hashPassword } from './password.js';
import { PasswordAttempts } from './password-attempts.js';
import { generateSecureToken } from './secure-token.js';
import { RegistrationNoticeService } from './registration-notice.service.js';
import {
  type IssuedRefreshToken,
  type SessionMetadata,
  SessionService,
} from './session.service.js';
import { TokenService } from './token.service.js';

/** One message for every credential failure, so accounts cannot be probed. */
export const INVALID_CREDENTIALS = 'Invalid email or password';
export const INVALID_SESSION = 'Invalid or expired session';
export const EMAIL_NOT_VERIFIED = 'EMAIL_NOT_VERIFIED';

/**
 * For admin sign-in only. Customers get the generic refusal, so that sign-in
 * never describes an account.
 */
export const emailNotVerified = () =>
  new ForbiddenException({
    statusCode: 403,
    error: 'Forbidden',
    code: EMAIL_NOT_VERIFIED,
    message: 'Email address has not been verified',
  });

export interface AccessTokenResponse {
  accessToken: string;
  tokenType: 'Bearer';
  /** Access token lifetime in seconds. */
  expiresIn: number;
}

export interface AuthenticatedUser {
  id: string;
  firstName: string;
  lastName: string | null;
  email: string;
  role: RoleName;
}

export interface LoginResponse extends AccessTokenResponse {
  user: AuthenticatedUser;
}

/** The response body, plus the refresh token the controller puts in a cookie. */
export interface AuthResult<TBody> {
  body: TBody;
  refresh: IssuedRefreshToken;
}

/** An EMAIL account whose password has just been checked. */
export interface PasswordAccount {
  id: string;
  passwordHash: string;
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  /** Verified against when no real hash exists, so timing does not reveal accounts. */
  private dummyHash?: Promise<string>;

  constructor(
    private readonly prisma: PrismaService,
    private readonly emailVerification: EmailVerificationService,
    private readonly sessions: SessionService,
    private readonly tokens: TokenService,
    private readonly registrationNotice: RegistrationNoticeService,
    private readonly attempts: PasswordAttempts,
  ) {}

  /**
   * Authenticates a customer by email and password and starts a session.
   * Every refusal looks the same, whatever the account's state.
   */
  login(
    dto: LoginDto,
    metadata: SessionMetadata,
    knownDevice = false,
  ): Promise<AuthResult<LoginResponse>> {
    return this.limitSignIn(dto, knownDevice, () =>
      this.authenticate(dto, metadata),
    );
  }

  /**
   * Every sign-in that checks a password, customer or admin, must go through
   * here: it limits guessing per address, whether or not an account exists.
   */
  limitSignIn<T>(
    { email }: LoginDto,
    knownDevice: boolean,
    check: () => Promise<T>,
  ): Promise<T> {
    return this.attempts.guard(
      knownDevice ? 'known device login' : 'login',
      email,
      check,
    );
  }

  private async authenticate(
    dto: LoginDto,
    metadata: SessionMetadata,
  ): Promise<AuthResult<LoginResponse>> {
    const user = await this.verifyCredentials(dto);
    if (!user) throw new UnauthorizedException(INVALID_CREDENTIALS);

    switch (checkCustomerEligibility(user)) {
      case 'inactive':
      case 'not_customer':
      case 'unverified':
        throw new UnauthorizedException(INVALID_CREDENTIALS);
      case 'eligible':
        break;
    }

    const refresh = await this.startSession(user, metadata);
    await this.upgradeHashIfNeeded(user.account, dto.password);
    const access = await this.tokens.signAccessToken({
      sub: user.id,
      sid: refresh.sessionId,
      role: RoleName.CUSTOMER,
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
          role: RoleName.CUSTOMER,
        },
      },
      refresh,
    };
  }

  /**
   * Starts a session unless the password was changed or the account disabled
   * while this login was running: that revoked every session, and this one
   * would have escaped it.
   */
  private async startSession(
    { id, account }: { id: string; account: PasswordAccount },
    metadata: SessionMetadata,
  ): Promise<IssuedRefreshToken> {
    return this.prisma.$transaction(async (tx) => {
      await lockUser(tx, id);
      if (!(await this.isStillValid(tx, id, account))) {
        throw new UnauthorizedException(INVALID_CREDENTIALS);
      }
      return this.sessions.create(id, metadata, new Date(), tx);
    });
  }

  /**
   * Whether the account is active and still has the password that was
   * checked. Only reliable while the caller holds the user's lock.
   */
  async isStillValid(
    tx: Pick<Prisma.TransactionClient, 'user'>,
    userId: string,
    { id, passwordHash }: PasswordAccount,
  ): Promise<boolean> {
    const user = await tx.user.findFirst({
      where: {
        id: userId,
        isActive: true,
        accounts: { some: { id, passwordHash } },
      },
      select: { id: true },
    });
    return user !== null;
  }

  /**
   * Finds the user behind an email and password, or null for any failure.
   * Says nothing about whether they may sign in: the caller must check that,
   * and must limit attempts (PasswordAttempts).
   */
  async verifyCredentials(dto: LoginDto) {
    // The DTO has already trimmed and lowercased the email.
    const user = await this.prisma.user.findUnique({
      where: { email: dto.email },
      select: {
        ...eligibilitySelect,
        firstName: true,
        lastName: true,
        email: true,
        accounts: {
          where: { provider: AuthProvider.EMAIL },
          select: { id: true, passwordHash: true },
        },
      },
    });
    const account = user?.accounts[0];
    const storedHash = account?.passwordHash ?? null;

    // Always run one Argon2 verification, even for unknown emails.
    const passwordMatches = await this.verifyPassword(
      storedHash ?? (await this.getDummyHash()),
      dto.password,
    );
    if (!user || !account || !storedHash || !passwordMatches) return null;
    return { ...user, account: { id: account.id, passwordHash: storedHash } };
  }

  /** Rotates the refresh token and issues a new access token. */
  async refresh(
    rawRefreshToken: string,
  ): Promise<AuthResult<AccessTokenResponse>> {
    const result = await this.sessions.rotate(rawRefreshToken);
    if (result.status !== 'rotated') {
      // Invalid, expired, revoked, reused or ineligible: indistinguishable.
      throw new UnauthorizedException(INVALID_SESSION);
    }

    const access = await this.tokens.signAccessToken({
      sub: result.userId,
      sid: result.refresh.sessionId,
      role: result.role,
      ...(result.mfa && { mfa: true }),
    });
    return {
      body: { ...access, tokenType: 'Bearer' },
      refresh: result.refresh,
    };
  }

  /** Revokes the session behind a refresh token. Unknown tokens are ignored. */
  async logout(rawRefreshToken: string): Promise<void> {
    await this.sessions.revoke(rawRefreshToken);
  }

  private getDummyHash(): Promise<string> {
    this.dummyHash ??= hashPassword('ceylora-timing-equalizer');
    return this.dummyHash;
  }

  private async verifyPassword(
    storedHash: string,
    password: string,
  ): Promise<boolean> {
    try {
      return await verify(storedHash, password);
    } catch {
      // A malformed stored hash: fail closed, without logging any secret.
      this.logger.error('A stored password hash could not be verified');
      return false;
    }
  }

  /** Re-hashes with current Argon2 settings if the stored hash is weaker. */
  async upgradeHashIfNeeded(
    { id: accountId, passwordHash }: PasswordAccount,
    password: string,
  ): Promise<void> {
    if (!needsRehash(passwordHash)) return;
    try {
      // Only if unchanged: a password set in the meantime must not be undone.
      await this.prisma.authAccount.updateMany({
        where: { id: accountId, passwordHash },
        data: { passwordHash: await hashPassword(password) },
      });
    } catch {
      // Best effort: the login itself already succeeded.
      this.logger.error(
        `Password hash upgrade failed for account ${accountId}`,
      );
    }
  }

  /**
   * Registers a customer. The account has no usable password until the owner of
   * the address chooses one through the emailed link.
   *
   * Every address costs the same two lookups before the answer; what differs
   * happens afterwards, so neither the answer nor its timing shows whether the
   * account exists.
   */
  async register(dto: RegisterDto, origin: RequestOrigin): Promise<void> {
    const role = await this.prisma.role.findUnique({
      where: { name: RoleName.CUSTOMER },
      select: { id: true },
    });
    if (!role) {
      this.logger.error('CUSTOMER role is missing from the roles table');
      throw new InternalServerErrorException();
    }
    // The DTO has already trimmed and lowercased the email.
    const existing = await this.prisma.user.findUnique({
      where: { email: dto.email },
      select: { id: true },
    });
    void this.completeRegistration(dto, role.id, existing !== null, origin);
  }

  /** Runs after the response, so it must never reject. */
  private async completeRegistration(
    dto: RegisterDto,
    roleId: string,
    taken: boolean,
    origin: RequestOrigin,
  ): Promise<void> {
    try {
      const created = taken ? null : await this.createCustomer(dto, roleId);
      // An existing account is never changed: its owner is only told.
      if (!created) {
        await this.registrationNotice.notify(dto.email, origin);
        return;
      }
      // Only after commit: an email is never sent for a rolled-back account.
      await this.emailVerification.sendVerificationEmail(
        created.user,
        created.verificationToken,
      );
    } catch (error) {
      // Only the error's name and code: its message can quote the address.
      const { name, code } = (error ?? {}) as { name?: string; code?: string };
      this.logger.error(
        `Registration failed: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
      );
    }
  }

  /**
   * Creates the user, its EMAIL account, its CUSTOMER role and its first
   * verification token in one transaction: all or nothing. Null if the address
   * was taken in the meantime.
   */
  private async createCustomer(dto: RegisterDto, roleId: string) {
    // The database requires a hash, so it gets one of a secret nobody keeps.
    // Hashed before the transaction so the slow hash never holds it open.
    const passwordHash = await hashPassword(generateSecureToken());
    try {
      return await this.prisma.$transaction(async (tx) => {
        const user = await tx.user.create({
          data: {
            firstName: dto.firstName,
            lastName: dto.lastName,
            email: dto.email,
            phoneNumber: dto.phoneNumber,
          },
          select: { id: true, email: true },
        });

        await tx.authAccount.create({
          data: {
            userId: user.id,
            provider: AuthProvider.EMAIL,
            // EMAIL accounts are keyed by the user's own id (approved design).
            providerAccountId: user.id,
            passwordHash,
          },
        });

        await tx.userRole.create({
          data: { userId: user.id, roleId },
        });

        const verificationToken = await this.emailVerification.issueToken(
          tx,
          user.id,
        );

        return { user, verificationToken };
      });
    } catch (error) {
      // Only users.email can realistically collide; every other unique value
      // here is a freshly generated UUID. The race-safe check is the index.
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        return null;
      }
      throw error;
    }
  }
}
