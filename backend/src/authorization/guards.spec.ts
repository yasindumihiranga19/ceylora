import { type ExecutionContext, HttpException, Logger } from '@nestjs/common';
import type { RoleName } from '../generated/prisma/client.js';
import { Authenticated, Public, Roles } from './access.decorators.js';
import type { AccessVerificationService } from './access-verification.service.js';
import { mfaRequired, unauthorized } from './authorization-errors.js';
import type { DenialAuditor } from './denial-auditor.js';
import { JwtAuthGuard } from './jwt-auth.guard.js';
import { RolesGuard } from './roles.guard.js';

class Routes {
  @Public() open() {}
  @Authenticated() member() {}
  @Roles('SENIOR_SUPER_ADMIN') senior() {}
  @Public() @Roles('CUSTOMER') conflict() {}
  undecorated() {}
}
type Route = keyof Routes;

const contextFor = (route: Route, request: object) =>
  ({
    getClass: () => Routes,
    getHandler: () =>
      (Routes.prototype as unknown as Record<string, object>)[route],
    switchToHttp: () => ({ getRequest: () => request }),
  }) as unknown as ExecutionContext;

const codeOf = (error: unknown) =>
  error instanceof HttpException
    ? (error.getResponse() as { code: string }).code
    : error;

const userWith = (role: RoleName) => ({ id: 'u', sessionId: 's', role });

const denials = { record: vi.fn() };
const auditor = denials as unknown as DenialAuditor;

describe('JwtAuthGuard', () => {
  const access = { verify: vi.fn() };
  const guard = new JwtAuthGuard(
    access as unknown as AccessVerificationService,
    auditor,
  );

  beforeEach(() => {
    vi.clearAllMocks();
    access.verify.mockResolvedValue(userWith('CUSTOMER'));
  });

  it('skips verification on a public route, even with a bad token', async () => {
    const request = { headers: { authorization: 'Bearer garbage' } };

    await expect(guard.canActivate(contextFor('open', request))).resolves.toBe(
      true,
    );
    expect(access.verify).not.toHaveBeenCalled();
    expect(request).not.toHaveProperty('user');
  });

  it.each(['member', 'senior', 'conflict', 'undecorated'] as const)(
    'authenticates the "%s" route and attaches the user',
    async (route) => {
      const request = { headers: { authorization: 'Bearer abc.def.ghi' } };

      await guard.canActivate(contextFor(route, request));

      expect(access.verify).toHaveBeenCalledWith('abc.def.ghi');
      expect(request).toHaveProperty('user', userWith('CUSTOMER'));
    },
  );

  it.each([undefined, '', 'Bearer', 'Bearer ', 'Basic abc', 'Bearer a b'])(
    'rejects the Authorization header %j',
    async (authorization) => {
      const error: unknown = await guard
        .canActivate(contextFor('member', { headers: { authorization } }))
        .catch((reason: unknown) => reason);

      expect(codeOf(error)).toBe('UNAUTHORIZED');
      expect(access.verify).not.toHaveBeenCalled();
    },
  );

  it('records a refused user, but not an unknown caller', async () => {
    const context = contextFor('member', {
      headers: { authorization: 'Bearer abc' },
    });
    const refused = mfaRequired('u');
    access.verify.mockRejectedValueOnce(refused);
    await expect(guard.canActivate(context)).rejects.toBe(refused);
    access.verify.mockRejectedValueOnce(unauthorized());
    await expect(guard.canActivate(context)).rejects.toThrow();

    expect(denials.record.mock.calls).toEqual([[context, refused]]);
  });
});

describe('RolesGuard', () => {
  const guard = new RolesGuard(auditor);
  const run = (route: Route, role?: RoleName): Promise<unknown> =>
    guard
      .canActivate(contextFor(route, role ? { user: userWith(role) } : {}))
      .catch(codeOf);

  beforeEach(() => {
    denials.record.mockReset();
    vi.spyOn(Logger.prototype, 'error').mockReturnValue(undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('allows a public route without a user', async () => {
    expect(await run('open')).toBe(true);
  });

  it('allows any role on an authenticated route', async () => {
    expect(await run('member', 'CUSTOMER')).toBe(true);
    expect(await run('member', 'JUNIOR_SUPER_ADMIN')).toBe(true);
  });

  it('allows only the listed role, with no implied hierarchy', async () => {
    expect(await run('senior', 'SENIOR_SUPER_ADMIN')).toBe(true);
    expect(await run('senior', 'JUNIOR_SUPER_ADMIN')).toBe('FORBIDDEN');
    expect(await run('senior', 'CUSTOMER')).toBe('FORBIDDEN');
  });

  it.each(['undecorated', 'conflict'] as const)(
    'denies the "%s" route even to a senior admin',
    async (route) => {
      expect(await run(route, 'SENIOR_SUPER_ADMIN')).toBe('FORBIDDEN');
    },
  );

  it.each([
    ['senior', 'ROLE_NOT_ALLOWED'],
    ['undecorated', 'INVALID_POLICY'],
  ] as const)('records why "%s" was refused', async (route, reason) => {
    await run(route, 'CUSTOMER');

    expect(denials.record).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.objectContaining({ userId: 'u', reason }),
    );
  });

  it('fails closed if no verified user is attached', async () => {
    expect(await run('member')).toBe('UNAUTHORIZED');
    expect(await run('senior')).toBe('UNAUTHORIZED');
  });
});
