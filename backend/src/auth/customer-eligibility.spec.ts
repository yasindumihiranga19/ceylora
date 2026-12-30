import {
  checkCustomerEligibility,
  type EligibilityCandidate,
} from './customer-eligibility.js';

const customer: EligibilityCandidate = {
  id: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
  isActive: true,
  isEmailVerified: true,
  roles: [{ role: { name: 'CUSTOMER' } }],
};

describe('checkCustomerEligibility', () => {
  it('accepts an active, verified customer', () => {
    expect(checkCustomerEligibility(customer)).toBe('eligible');
  });

  it('rejects an inactive account', () => {
    expect(checkCustomerEligibility({ ...customer, isActive: false })).toBe(
      'inactive',
    );
  });

  it.each([
    [
      'a SENIOR_SUPER_ADMIN',
      [{ role: { name: 'SENIOR_SUPER_ADMIN' as const } }],
    ],
    [
      'a JUNIOR_SUPER_ADMIN',
      [{ role: { name: 'JUNIOR_SUPER_ADMIN' as const } }],
    ],
    ['a user without a role', []],
  ])('rejects %s', (_case, roles) => {
    expect(checkCustomerEligibility({ ...customer, roles })).toBe(
      'not_customer',
    );
  });

  it('rejects an unverified email', () => {
    expect(
      checkCustomerEligibility({ ...customer, isEmailVerified: false }),
    ).toBe('unverified');
  });

  it('reports inactive before role or verification', () => {
    expect(
      checkCustomerEligibility({
        ...customer,
        isActive: false,
        isEmailVerified: false,
        roles: [{ role: { name: 'SENIOR_SUPER_ADMIN' } }],
      }),
    ).toBe('inactive');
  });

  it('reports a non-customer before an unverified email', () => {
    expect(
      checkCustomerEligibility({
        ...customer,
        isEmailVerified: false,
        roles: [{ role: { name: 'SENIOR_SUPER_ADMIN' } }],
      }),
    ).toBe('not_customer');
  });
});
