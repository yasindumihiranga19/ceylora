import { type ExecutionContext, HttpException, Logger } from '@nestjs/common';
import type { RoleName } from '../generated/prisma/client.js';
import { Authenticated, Public, Roles } from './access.decorators.js';
import type { AccessVerificationService } from './access-verification.service.js';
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

describe('JwtAuthGuard', () => {
  const access = { verify: vi.fn() };
  const guard = new JwtAuthGuard(
    access as unknown as AccessVerificationService,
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
});

describe('RolesGuard', () => {
  const guard = new RolesGuard();
  const run = (route: Route, role?: RoleName): unknown => {
    try {
      return guard.canActivate(
        contextFor(route, role ? { user: userWith(role) } : {}),
      );
    } catch (error) {
      return codeOf(error);
    }
  };

  beforeEach(() => {
    vi.spyOn(Logger.prototype, 'error').mockReturnValue(undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('allows a public route without a user', () => {
    expect(run('open')).toBe(true);
  });

  it('allows any role on an authenticated route', () => {
    expect(run('member', 'CUSTOMER')).toBe(true);
    expect(run('member', 'JUNIOR_SUPER_ADMIN')).toBe(true);
  });

  it('allows only the listed role, with no implied hierarchy', () => {
    expect(run('senior', 'SENIOR_SUPER_ADMIN')).toBe(true);
    expect(run('senior', 'JUNIOR_SUPER_ADMIN')).toBe('FORBIDDEN');
    expect(run('senior', 'CUSTOMER')).toBe('FORBIDDEN');
  });

  it.each(['undecorated', 'conflict'] as const)(
    'denies the "%s" route even to a senior admin',
    (route) => {
      expect(run(route, 'SENIOR_SUPER_ADMIN')).toBe('FORBIDDEN');
    },
  );

  it('fails closed if no verified user is attached', () => {
    expect(run('member')).toBe('UNAUTHORIZED');
    expect(run('senior')).toBe('UNAUTHORIZED');
  });
});
