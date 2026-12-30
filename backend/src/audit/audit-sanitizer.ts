import { isIP } from 'node:net';

/** Room for browsers' long names, not for payloads. */
const USER_AGENT_MAX = 255;
/** The longest text form of an IPv6 address. */
const IP_MAX = 45;

/** Long unbroken runs: a token or key, never part of a real user agent. */
const TOKEN_LIKE = /[A-Za-z0-9_+=-]{32,}/g;

export const TARGET_ID_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;

/** Only a real address: the value may come from a proxy header. */
export const safeIpAddress = (value: string | undefined): string | null =>
  value && value.length <= IP_MAX && isIP(value) ? value : null;

/**
 * The client writes this header, so control characters (which could forge log
 * lines) are removed and anything resembling a token is masked.
 */
export function safeUserAgent(value: string | undefined): string | null {
  const text = value
    ?.replace(/\p{C}/gu, '')
    .replace(TOKEN_LIKE, '[redacted]')
    .trim()
    .slice(0, USER_AGENT_MAX);
  return text || null;
}
