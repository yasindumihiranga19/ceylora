import type { Request, Response } from 'express';
import type { AuthResult } from '../auth/auth.service.js';
import type { KnownDevices } from '../auth/known-devices.js';
import { setRefreshCookie } from '../auth/refresh-cookie.js';
import type { SessionMetadata } from '../auth/session.service.js';

export const metadataOf = (req: Request): SessionMetadata => ({
  userAgent: req.get('user-agent'),
  ipAddress: req.ip,
});

/**
 * The refresh token goes in the cookie only, never in the body. MFA is done by
 * now, so the browser is remembered too: the password alone is not enough.
 */
export async function respondWithSession<TBody>(
  res: Response,
  devices: KnownDevices,
  { body, refresh }: AuthResult<TBody>,
): Promise<TBody> {
  setRefreshCookie(res, refresh.token, refresh.expiresAt);
  await devices.rememberSession(res, refresh.sessionId);
  return body;
}
