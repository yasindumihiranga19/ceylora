import type { Request } from 'express';
import type { RoleName } from '../generated/prisma/client.js';

/** The caller, as verified against the database for this request. */
export interface RequestUser {
  readonly id: string;
  readonly sessionId: string;
  /** Read from the database, never from the token. */
  readonly role: RoleName;
}

/** A request on a protected route, after JwtAuthGuard. */
export interface AuthenticatedRequest extends Request {
  user: RequestUser;
}
