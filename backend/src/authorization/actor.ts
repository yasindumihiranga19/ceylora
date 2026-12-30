import type { AuditActor } from '../audit/audit-events.js';
import type { AuthenticatedRequest } from './request-user.js';

/** Who is acting, for the audit log: the user JwtAuthGuard verified. */
export const actorOf = (req: AuthenticatedRequest): AuditActor => ({
  userId: req.user.id,
  ipAddress: req.ip,
  userAgent: req.get('user-agent'),
});
