import {
  ConflictException,
  Injectable,
  InternalServerErrorException,
  Logger,
} from '@nestjs/common';
import { argon2id, hash } from 'argon2';
import { AuthProvider, Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { RegisterDto } from './dto/register.dto.js';
import { EmailVerificationService } from './email-verification.service.js';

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

  constructor(
    private readonly prisma: PrismaService,
    private readonly emailVerification: EmailVerificationService,
  ) {}

  /**
   * Registers a customer with email and password. The user, its EMAIL account,
   * its CUSTOMER role and its first verification token are created in one
   * transaction: all or nothing. The verification email is sent afterwards.
   */
  async register(dto: RegisterDto): Promise<RegisteredUser> {
    // Hashed before the transaction so the slow hash never holds it open.
    const passwordHash = await hash(dto.password, { type: argon2id });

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
