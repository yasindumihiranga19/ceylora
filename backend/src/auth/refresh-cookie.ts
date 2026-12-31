import type { CookieOptions, Request, Response } from 'express';
import { API_PREFIX } from '../app.setup.js';

export const REFRESH_COOKIE_NAME = 'ceylora_refresh';

/**
 * HttpOnly: page scripts cannot read it. Secure: HTTPS only (browsers also
 * allow it on http://localhost). SameSite=Strict: never sent on cross-site
 * requests, which blocks CSRF against refresh and logout. Host-only (no
 * Domain), and scoped to the auth routes so no other request carries it.
 */
export const authCookieOptions: CookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: `/${API_PREFIX}/auth`,
};

/** Expires with the session itself: 7 days after login, not extended. */
export function setRefreshCookie(
  res: Response,
  token: string,
  expiresAt: Date,
): void {
  res.cookie(REFRESH_COOKIE_NAME, token, {
    ...authCookieOptions,
    expires: expiresAt,
  });
}

export function clearRefreshCookie(res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, authCookieOptions);
}

export function readRefreshCookie(req: Request): string | undefined {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const value = cookies?.[REFRESH_COOKIE_NAME];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}
