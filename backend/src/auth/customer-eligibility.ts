import {
  AuthProvider,
  RoleName,
  type Prisma,
} from '../generated/prisma/client.js';

/** The user fields needed to decide whether a customer may hold a session. */
export const eligibilitySelect = {
  id: true,
  isActive: true,
  isEmailVerified: true,
  roles: { select: { role: { select: { name: true } } } },
} as const satisfies Prisma.UserSelect;

/** Matches customers only, never admins. */
export const isCustomer = {
  roles: { some: { role: { name: RoleName.CUSTOMER } } },
} satisfies Prisma.UserWhereInput;

/**
 * Active customers with a password. Not admins, who also have MFA. Unverified
 * customers may: whoever registered the address first may not own it.
 */
export const canResetPassword = {
  isActive: true,
  ...isCustomer,
  accounts: { some: { provider: AuthProvider.EMAIL } },
} satisfies Prisma.UserWhereInput;

export type EligibilityCandidate = Prisma.UserGetPayload<{
  select: typeof eligibilitySelect;
}>;

export type CustomerEligibility =
  'eligible' | 'inactive' | 'not_customer' | 'unverified';

/**
 * Shared by login and refresh so both apply the same rules, in this order:
 * active account, CUSTOMER role (admins use a separate login), verified email.
 */
export function checkCustomerEligibility(
  user: EligibilityCandidate,
): CustomerEligibility {
  if (!user.isActive) return 'inactive';
  // Each user holds at most one role (unique index on user_roles.user_id).
  if (user.roles[0]?.role.name !== RoleName.CUSTOMER) return 'not_customer';
  if (!user.isEmailVerified) return 'unverified';
  return 'eligible';
}
