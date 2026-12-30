import { resolveAccessPolicy } from './access-policy.js';
import { Authenticated, Public, Roles } from './access.decorators.js';

const policyOf = (controller: new () => object, method = 'route') =>
  resolveAccessPolicy(
    controller,
    (controller.prototype as Record<string, object>)[method],
  );

describe('resolveAccessPolicy', () => {
  it('reports a route without any decorator as missing', () => {
    class Plain {
      route() {}
    }
    expect(policyOf(Plain)).toEqual({ type: 'missing' });
  });

  it('reads each decorator from a method', () => {
    class Methods {
      @Public() open() {}
      @Authenticated() member() {}
      @Roles('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN') admin() {}
    }
    expect(policyOf(Methods, 'open')).toEqual({ type: 'public' });
    expect(policyOf(Methods, 'member')).toEqual({ type: 'authenticated' });
    expect(policyOf(Methods, 'admin')).toEqual({
      type: 'roles',
      roles: ['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'],
    });
  });

  it('falls back to the controller, and lets a method replace it', () => {
    @Roles('SENIOR_SUPER_ADMIN')
    class Mixed {
      route() {}
      @Public() open() {}
      @Roles('CUSTOMER') customer() {}
    }
    expect(policyOf(Mixed)).toEqual({
      type: 'roles',
      roles: ['SENIOR_SUPER_ADMIN'],
    });
    expect(policyOf(Mixed, 'open')).toEqual({ type: 'public' });
    expect(policyOf(Mixed, 'customer')).toEqual({
      type: 'roles',
      roles: ['CUSTOMER'],
    });
  });

  it('lets a method tighten a public controller', () => {
    @Public()
    class Open {
      @Roles('SENIOR_SUPER_ADMIN') route() {}
    }
    expect(policyOf(Open)).toMatchObject({ type: 'roles' });
  });

  it('rejects contradictory decorators on one method, in either order', () => {
    class Conflicts {
      @Public() @Roles('CUSTOMER') a() {}
      @Roles('CUSTOMER') @Public() b() {}
      @Public() @Authenticated() c() {}
      @Roles('CUSTOMER') @Roles('SENIOR_SUPER_ADMIN') d() {}
    }
    for (const method of ['a', 'b', 'c', 'd']) {
      expect(policyOf(Conflicts, method)).toMatchObject({ type: 'invalid' });
    }
  });

  it('rejects contradictory decorators on a controller', () => {
    @Public()
    @Roles('CUSTOMER')
    class Conflict {
      route() {}
    }
    expect(policyOf(Conflict)).toMatchObject({ type: 'invalid' });
  });

  it('rejects @Roles() without a role', () => {
    const roles = Roles as (...names: string[]) => MethodDecorator;
    class Empty {
      @roles() route() {}
    }
    expect(policyOf(Empty)).toMatchObject({ type: 'invalid' });
  });

  it('inherits a parent controller rule without changing the parent', () => {
    @Roles('SENIOR_SUPER_ADMIN')
    class Parent {
      route() {}
    }
    class Child extends Parent {}
    @Authenticated()
    class Redefined extends Parent {}

    expect(policyOf(Child)).toMatchObject({ type: 'roles' });
    expect(policyOf(Redefined)).toEqual({ type: 'authenticated' });
    expect(policyOf(Parent)).toMatchObject({ type: 'roles' });
  });
});
