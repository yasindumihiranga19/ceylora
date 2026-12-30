import type { AdminRole } from '../auth/admin-eligibility.js';
import type { AuthenticatedUser } from '../auth/auth.service.js';
import { AuthProvider, type Prisma } from '../generated/prisma/client.js';

export interface NewAdminAccount {
  /** Chosen in advance: the TOTP secret is encrypted for this id. */
  accountId: string;
  firstName: string;
  lastName: string | null;
  email: string;
  passwordHash: string;
  secretEncrypted: string;
  /** Always fixed by the calling code, never taken from input. */
  role: AdminRole;
}

/**
 * Creates an admin with a password and a pending authenticator. The caller
 * must confirm a first code (MfaService.activate) in the same transaction, so
 * an admin without working MFA is never committed. Fails with P2002 if the
 * email belongs to any account: accounts are never converted.
 */
export async function createAdminAccount(
  tx: Prisma.TransactionClient,
  account: NewAdminAccount,
): Promise<AuthenticatedUser & { role: AdminRole }> {
  const { accountId, firstName, lastName, email, role: name } = account;
  const role = await tx.role.findUnique({
    where: { name },
    select: { id: true },
  });
  if (!role) throw new Error(`${name} is missing from the roles table`);

  await tx.user.create({
    data: { id: accountId, firstName, lastName, email, isEmailVerified: true },
    select: { id: true },
  });
  await tx.authAccount.create({
    data: {
      userId: accountId,
      provider: AuthProvider.EMAIL,
      providerAccountId: accountId,
      passwordHash: account.passwordHash,
    },
    select: { id: true },
  });
  await tx.userRole.create({
    data: { userId: accountId, roleId: role.id },
    select: { userId: true },
  });
  await tx.adminMfa.create({
    data: { userId: accountId, secretEncrypted: account.secretEncrypted },
    select: { userId: true },
  });
  return { id: accountId, firstName, lastName, email, role: name };
}
