import { createHash, randomBytes } from 'node:crypto';

/** 32 random bytes = 256 bits, encoded as 43 base64url characters. */
const TOKEN_BYTES = 32;

/** Shape of a token produced by generateSecureToken(). */
export const SECURE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** A fresh, unguessable token. Send it to the user; never store it. */
export const generateSecureToken = (): string =>
  randomBytes(TOKEN_BYTES).toString('base64url');

/**
 * SHA-256 of a token, as 64 hex characters: the only form that is stored.
 * A fast unsalted hash is enough because the token itself is 256 random bits,
 * and it keeps lookups to a single unique-index read.
 */
export const hashSecureToken = (token: string): string =>
  createHash('sha256').update(token).digest('hex');

/**
 * A frontend link carrying a token in its fragment, which never reaches
 * servers, proxies or Referer headers.
 */
export const buildTokenUrl = (pageUrl: string, token: string): string => {
  const url = new URL(pageUrl);
  url.hash = `token=${token}`;
  return url.toString();
};
