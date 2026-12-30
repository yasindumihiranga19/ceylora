import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
} from '@nestjs/common';
import type { AuthenticatedRequest } from './request-user.js';
import { resolveAccessPolicy } from './access-policy.js';
import { AccessVerificationService } from './access-verification.service.js';
import { AccessDenied, unauthorized } from './authorization-errors.js';
import { DenialAuditor } from './denial-auditor.js';

const BEARER_PATTERN = /^Bearer ([^\s]+)$/i;

/**
 * Global, runs first. Authenticates every route that is not explicitly public
 * (also those with a missing or invalid policy) and sets `request.user`.
 */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    private readonly access: AccessVerificationService,
    private readonly denials: DenialAuditor,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const policy = resolveAccessPolicy(
      context.getClass(),
      context.getHandler(),
    );
    if (policy.type === 'public') return true;

    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const token = BEARER_PATTERN.exec(request.headers.authorization ?? '')?.[1];
    if (!token) throw unauthorized();

    try {
      request.user = await this.access.verify(token);
    } catch (error) {
      if (error instanceof AccessDenied) {
        await this.denials.record(context, error);
      }
      throw error;
    }
    return true;
  }
}
