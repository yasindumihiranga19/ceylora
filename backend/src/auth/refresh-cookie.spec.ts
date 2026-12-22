import type { Request, Response } from 'express';
import {
  clearRefreshCookie,
  readRefreshCookie,
  REFRESH_COOKIE_NAME,
  setRefreshCookie,
} from './refresh-cookie.js';

const secureOptions = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/api/auth',
};

const mockResponse = () => {
  const res = { cookie: vi.fn(), clearCookie: vi.fn() };
  return { res, typed: res as unknown as Response };
};

describe('refresh cookie', () => {
  it('is HttpOnly, Secure, SameSite=Strict, host-only and scoped to /api/auth', () => {
    const { res, typed } = mockResponse();
    const expiresAt = new Date('2026-12-29T10:00:00Z');

    setRefreshCookie(typed, 'session.secret', expiresAt);

    expect(res.cookie).toHaveBeenCalledWith(
      REFRESH_COOKIE_NAME,
      'session.secret',
      { ...secureOptions, expires: expiresAt },
    );
    const options = res.cookie.mock.calls[0][2] as Record<string, unknown>;
    expect(options).not.toHaveProperty('domain');
  });

  it('is cleared with the same attributes, so the browser removes it', () => {
    const { res, typed } = mockResponse();

    clearRefreshCookie(typed);

    expect(res.clearCookie).toHaveBeenCalledWith(
      REFRESH_COOKIE_NAME,
      secureOptions,
    );
  });

  describe('readRefreshCookie', () => {
    const requestWith = (cookies: unknown) => ({ cookies }) as Request;

    it('returns the cookie value', () => {
      expect(
        readRefreshCookie(requestWith({ [REFRESH_COOKIE_NAME]: 'abc.def' })),
      ).toBe('abc.def');
    });

    it.each([
      ['no cookies parsed', undefined],
      ['no refresh cookie', { other: 'x' }],
      ['an empty value', { [REFRESH_COOKIE_NAME]: '' }],
      ['a non-string value', { [REFRESH_COOKIE_NAME]: { a: 1 } }],
    ])('returns undefined for %s', (_case, cookies) => {
      expect(readRefreshCookie(requestWith(cookies))).toBeUndefined();
    });
  });
});
