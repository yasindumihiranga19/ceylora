import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { Env } from '../config/env.schema.js';

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** Allows the format or key to change later without guessing. */
const VERSION = 'v1';

/**
 * Encrypts TOTP secrets at rest. Each value is bound to its user, so a row
 * copied to another account does not decrypt.
 */
@Injectable()
export class MfaSecretCipher {
  private readonly key: Buffer;

  constructor(config: ConfigService<Env, true>) {
    this.key = Buffer.from(
      config.get('MFA_ENCRYPTION_KEY', { infer: true }),
      'base64',
    );
  }

  /** Returns "v1.<iv>.<ciphertext>.<tag>", each part base64url. */
  encrypt(secret: Buffer, userId: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(ALGORITHM, this.key, iv, {
      authTagLength: TAG_BYTES,
    }).setAAD(Buffer.from(userId));
    const encrypted = Buffer.concat([cipher.update(secret), cipher.final()]);
    return [VERSION, ...[iv, encrypted, cipher.getAuthTag()].map(encode)].join(
      '.',
    );
  }

  /** Throws if the value was altered, or belongs to another user or key. */
  decrypt(stored: string, userId: string): Buffer {
    const [version, iv, encrypted, tag] = stored.split('.');
    if (version !== VERSION || !iv || !encrypted || !tag) {
      throw new Error('Stored MFA secret has an unknown format');
    }
    const decipher = createDecipheriv(ALGORITHM, this.key, decode(iv), {
      authTagLength: TAG_BYTES,
    })
      .setAAD(Buffer.from(userId))
      .setAuthTag(decode(tag));
    return Buffer.concat([
      decipher.update(decode(encrypted)),
      decipher.final(),
    ]);
  }
}

const encode = (part: Buffer): string => part.toString('base64url');
const decode = (part: string): Buffer => Buffer.from(part, 'base64url');
