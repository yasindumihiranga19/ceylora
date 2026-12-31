import type { ConfigService } from '@nestjs/config';
import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import type { Env } from '../config/env.schema.js';

/** What Signer.sign produces: 32 bytes as base64url. */
export const SIGNATURE_PATTERN = '[A-Za-z0-9_-]{43}';

/**
 * Signs values that need no storage. Each purpose has its own key, derived
 * from JWT_ACCESS_SECRET, so a value signed for one is worthless for another
 * and never passes as an access token.
 */
export class Signer {
  private readonly key: Buffer;

  constructor(config: ConfigService<Env, true>, purpose: string) {
    this.key = Buffer.from(
      hkdfSync(
        'sha256',
        config.get('JWT_ACCESS_SECRET', { infer: true }),
        '',
        purpose,
        32,
      ),
    );
  }

  /** The parts must not contain NUL, which separates them. */
  sign(...parts: (string | number)[]): string {
    return this.digest(parts).toString('base64url');
  }

  /** In constant time. `signature` must match SIGNATURE_PATTERN. */
  matches(signature: string, ...parts: (string | number)[]): boolean {
    return timingSafeEqual(
      Buffer.from(signature, 'base64url'),
      this.digest(parts),
    );
  }

  private digest(parts: (string | number)[]): Buffer {
    return createHmac('sha256', this.key).update(parts.join('\0')).digest();
  }
}
