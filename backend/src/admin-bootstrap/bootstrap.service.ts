import { Injectable, UnauthorizedException } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import {
  createAdminAccount,
  type NewAdminAccount,
} from '../admin-auth/admin-account.js';
import { type MfaSetup, MfaService } from '../admin-auth/mfa.service.js';
import { hashPassword } from '../auth/password.js';
import { Prisma, RoleName } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/** A reason to stop that is safe to show as it is. */
export class BootstrapError extends Error {}

export interface SeniorAdminDetails {
  firstName: string;
  lastName?: string;
  email: string;
  password: string;
}

/** Held in memory only, until the first authenticator code is correct. */
export interface PendingSeniorAdmin {
  account: NewAdminAccount;
  setup: MfaSetup;
}

const seniorExists = () =>
  new BootstrapError(
    'A Senior Admin already exists. This command only creates the first one.',
  );
const emailTaken = () =>
  new BootstrapError(
    'This email already belongs to an account. Existing accounts are never converted.',
  );

/** Creates the first senior admin. Used by the command line only. */
@Injectable()
export class BootstrapService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly mfa: MfaService,
  ) {}

  /** Checks the live connection is the database the operator confirmed. */
  async assertDatabase(expected: string): Promise<void> {
    const [{ name }] = await this.prisma.$queryRaw<
      { name: string }[]
    >`SELECT current_database()::text AS name`;
    if (name !== expected) {
      throw new BootstrapError(
        `Connected to "${name}" instead of the confirmed database.`,
      );
    }
  }

  /** Disabled senior admins count too: this must not become a way around that. */
  async assertNoSeniorAdmin(
    client: Pick<Prisma.TransactionClient, 'userRole'> = this.prisma,
  ): Promise<void> {
    const count = await client.userRole.count({
      where: { role: { name: RoleName.SENIOR_SUPER_ADMIN } },
    });
    if (count > 0) throw seniorExists();
  }

  async assertEmailFree(email: string): Promise<void> {
    const user = await this.prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (user) throw emailTaken();
  }

  /** Hashes the password and creates the TOTP secret. Stores nothing. */
  async prepare(details: SeniorAdminDetails): Promise<PendingSeniorAdmin> {
    const { firstName, lastName = null, email, password } = details;
    const accountId = randomUUID();
    const passwordHash = await hashPassword(password);
    const { secretEncrypted, setup } = await this.mfa.createSecret(
      accountId,
      email,
    );
    const role = RoleName.SENIOR_SUPER_ADMIN;
    return {
      account: {
        accountId,
        firstName,
        lastName,
        email,
        passwordHash,
        secretEncrypted,
        role,
      },
      setup,
    };
  }

  /**
   * Creates the account with MFA on, all or nothing. Returns the recovery
   * codes, or null if the code was wrong and nothing was stored.
   */
  async complete(
    { account }: PendingSeniorAdmin,
    code: string,
    now = new Date(),
  ): Promise<string[] | null> {
    try {
      return await this.prisma.$transaction(async (tx) => {
        // Every new senior admin references this row, so locking it makes a
        // concurrent run wait here and then fail the check below.
        await tx.$queryRaw`SELECT id FROM roles WHERE name = 'SENIOR_SUPER_ADMIN' FOR UPDATE`;
        await this.assertNoSeniorAdmin(tx);
        await createAdminAccount(tx, account);
        return this.mfa.activate(tx, account.accountId, code, now);
      });
    } catch (error) {
      if (error instanceof UnauthorizedException) return null;
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        throw emailTaken();
      }
      throw error;
    }
  }
}
