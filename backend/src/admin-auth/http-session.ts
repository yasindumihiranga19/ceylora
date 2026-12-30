import type { Request, Response } from 'express';
import type { AuthResult } from '../auth/auth.service.js';
import { setRefreshCookie } from '../auth/refresh-cookie.js';
import type { SessionMetadata } from '../auth/session.service.js';

export const metadataOf = (req: Request): SessionMetadata => ({
  userAgent: req.get('user-agent'),
  ipAddress: req.ip,
});

/** The refresh token goes in the cookie only, never in the body. */
export function respondWithSession<TBody>(
  res: Response,
  { body, refresh }: AuthResult<TBody>,
): TBody {
  setRefreshCookie(res, refresh.token, refresh.expiresAt);
  return body;
}
