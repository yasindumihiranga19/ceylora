import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
  Logger,
} from '@nestjs/common';
import type { AuthenticatedRequest } from './request-user.js';
import { resolveAccessPolicy } from './access-policy.js';
import { forbidden, unauthorized } from './authorization-errors.js';
import { DenialAuditor } from './denial-auditor.js';

/**
 * Global, runs after JwtAuthGuard. Applies the route's access policy and
 * denies by default. Whether the user owns a resource is for services to check.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  private readonly logger = new Logger(RolesGuard.name);

  constructor(private readonly denials: DenialAuditor) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const controller = context.getClass();
    const handler = context.getHandler();
    const policy = resolveAccessPolicy(controller, handler);
    if (policy.type === 'public') return true;

    const { user } = context
      .switchToHttp()
      .getRequest<Partial<AuthenticatedRequest>>();
    if (!user) throw unauthorized();

    let denied;
    switch (policy.type) {
      case 'authenticated':
        return true;
      case 'roles':
        if (policy.roles.includes(user.role)) return true;
        denied = forbidden(user.id, 'ROLE_NOT_ALLOWED');
        break;
      default:
        this.logger.error(
          `Denied ${controller.name}.${handler.name}: ${policy.type} access policy`,
        );
        denied = forbidden(user.id, 'INVALID_POLICY');
    }
    await this.denials.record(context, denied);
    throw denied;
  }
}
