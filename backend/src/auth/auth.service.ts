import {
  ConflictException,
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { needsRehash, verify } from 'argon2';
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

/** Only for someone who has proved they know the password. */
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

/** What registration returns: no password hash, tokens or internal flags. */
export interface RegisteredUser {
  id: string;
  firstName: string;
  lastName: string | null;
  email: string;
  phoneNumber: string | null;
  isEmailVerified: boolean;
  role: RoleName;
  createdAt: Date;
}

/** An EMAIL account whose password has just been checked. */
export interface PasswordAccount {
  id: string;
  passwordHash: string;
}

const safeUserFields = {
  id: true,
  firstName: true,
  lastName: true,
  email: true,
  phoneNumber: true,
  isEmailVerified: true,
  createdAt: true,
} as const satisfies Prisma.UserSelect;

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
  ) {}

  /**
   * Authenticates a customer by email and password and starts a session.
   * Credentials are checked first; account state is only disclosed to someone
   * who has proved they know the password.
   */
  async login(
    dto: LoginDto,
    metadata: SessionMetadata,
  ): Promise<AuthResult<LoginResponse>> {
    const user = await this.verifyCredentials(dto);
    if (!user) throw new UnauthorizedException(INVALID_CREDENTIALS);

    switch (checkCustomerEligibility(user)) {
      case 'inactive':
      case 'not_customer':
        throw new UnauthorizedException(INVALID_CREDENTIALS);
      case 'unverified':
        throw emailNotVerified();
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
   * Says nothing about whether they may sign in: the caller must check that.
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
   * Registers a customer with email and password. The user, its EMAIL account,
   * its CUSTOMER role and its first verification token are created in one
   * transaction: all or nothing. The verification email is sent afterwards.
   */
  async register(dto: RegisterDto): Promise<RegisteredUser> {
    // Hashed before the transaction so the slow hash never holds it open.
    const passwordHash = await hashPassword(dto.password);

    const { user, verificationToken } = await this.createCustomer(
      dto,
      passwordHash,
    );

    // Only after commit: an email is never sent for a rolled-back account.
    await this.emailVerification.sendVerificationEmail(user, verificationToken);

    return user;
  }

  private async createCustomer(
    dto: RegisterDto,
    passwordHash: string,
  ): Promise<{ user: RegisteredUser; verificationToken: string }> {
    try {
      return await this.prisma.$transaction(async (tx) => {
        const role = await tx.role.findUnique({
          where: { name: RoleName.CUSTOMER },
          select: { id: true },
        });
        if (!role) {
          this.logger.error('CUSTOMER role is missing from the roles table');
          throw new InternalServerErrorException();
        }

        // The DTO has already trimmed and lowercased the email.
        const user = await tx.user.create({
          data: {
            firstName: dto.firstName,
            lastName: dto.lastName,
            email: dto.email,
            phoneNumber: dto.phoneNumber,
          },
          select: safeUserFields,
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
          data: { userId: user.id, roleId: role.id },
        });

        const verificationToken = await this.emailVerification.issueToken(
          tx,
          user.id,
        );

        return {
          user: { ...user, role: RoleName.CUSTOMER },
          verificationToken,
        };
      });
    } catch (error) {
      // Only users.email can realistically collide; every other unique value
      // here is a freshly generated UUID. The race-safe check is the index.
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw new ConflictException(
          'An account with this email already exists',
        );
      }
      throw error;
    }
  }
}
