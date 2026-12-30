import type { RoleName } from '../generated/prisma/client.js';
import { accessDecorator } from './access-policy.js';

// Use exactly one of these per controller or method. A method's decorator
// replaces its controller's. A route with neither is denied.

/** Anyone may call the route: no token is read. */
export const Public = () => accessDecorator({ type: 'public' });

/** Any signed-in user may call the route, whatever their role. */
export const Authenticated = () => accessDecorator({ type: 'authenticated' });

/** Only signed-in users who currently hold one of these roles. */
export const Roles = (...roles: [RoleName, ...RoleName[]]) =>
  accessDecorator({ type: 'roles', roles });
