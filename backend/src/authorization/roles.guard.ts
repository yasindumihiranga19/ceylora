import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
  Logger,
} from '@nestjs/common';
import type { AuthenticatedRequest } from './request-user.js';
import { resolveAccessPolicy } from './access-policy.js';
import { forbidden, unauthorized } from './authorization-errors.js';

/**
 * Global, runs after JwtAuthGuard. Applies the route's access policy and
 * denies by default. Whether the user owns a resource is for services to check.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  private readonly logger = new Logger(RolesGuard.name);

  canActivate(context: ExecutionContext): boolean {
    const controller = context.getClass();
    const handler = context.getHandler();
    const policy = resolveAccessPolicy(controller, handler);
    if (policy.type === 'public') return true;

    const { user } = context
      .switchToHttp()
      .getRequest<Partial<AuthenticatedRequest>>();
    if (!user) throw unauthorized();

    switch (policy.type) {
      case 'authenticated':
        return true;
      case 'roles':
        if (policy.roles.includes(user.role)) return true;
        throw forbidden();
      default:
        this.logger.error(
          `Denied ${controller.name}.${handler.name}: ${policy.type} access policy`,
        );
        throw forbidden();
    }
  }
}
