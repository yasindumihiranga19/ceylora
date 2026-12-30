import { RoleName } from '../generated/prisma/client.js';
import type { EligibilityCandidate } from './customer-eligibility.js';

export type AdminRole =
  typeof RoleName.SENIOR_SUPER_ADMIN | typeof RoleName.JUNIOR_SUPER_ADMIN;

export const isAdminRole = (role: RoleName | undefined): role is AdminRole =>
  role === RoleName.SENIOR_SUPER_ADMIN || role === RoleName.JUNIOR_SUPER_ADMIN;

export type AdminEligibility =
  | { status: 'eligible'; role: AdminRole }
  | { status: 'inactive' | 'not_admin' | 'unverified' };

/** The admin counterpart of checkCustomerEligibility: same rules, same order. */
export function adminEligibility(user: EligibilityCandidate): AdminEligibility {
  if (!user.isActive) return { status: 'inactive' };
  const role = user.roles[0]?.role.name;
  if (!isAdminRole(role)) return { status: 'not_admin' };
  if (!user.isEmailVerified) return { status: 'unverified' };
  return { status: 'eligible', role };
}
