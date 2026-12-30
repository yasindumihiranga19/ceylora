import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import type { Env } from '../config/env.schema.js';
import { allMfaKeys } from '../config/mfa-keys.js';

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Encrypts TOTP secrets at rest. Each value is bound to its user, so a row
 * copied to another account does not decrypt, and names the version of the key
 * that encrypted it, so several keys can be in use while they are rotated.
 */
@Injectable()
export class MfaSecretCipher {
  /** By their prefix in stored values, such as "v1". */
  private readonly keys: Map<string, Buffer>;
  /** The version new values get. */
  readonly activeVersion: string;

  constructor(config: ConfigService<Env, true>) {
    this.keys = new Map(
      allMfaKeys(
        config.get('MFA_ENCRYPTION_KEY', { infer: true }),
        config.get('MFA_ENCRYPTION_KEYS', [], { infer: true }),
      ).map(({ version, key }) => [`v${version}`, Buffer.from(key, 'base64')]),
    );
    this.activeVersion = `v${config.get('MFA_ENCRYPTION_ACTIVE_VERSION', 1, { infer: true })}`;
    // Fails at startup, not at an admin's next login.
    this.keyFor(this.activeVersion);
  }

  get versions(): string[] {
    return [...this.keys.keys()];
  }

  /** Returns "v<key version>.<iv>.<ciphertext>.<tag>", each part base64url. */
  encrypt(secret: Buffer, userId: string): string {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(
      ALGORITHM,
      this.keyFor(this.activeVersion),
      iv,
      { authTagLength: TAG_BYTES },
    ).setAAD(Buffer.from(userId));
    const encrypted = Buffer.concat([cipher.update(secret), cipher.final()]);
    return [
      this.activeVersion,
      ...[iv, encrypted, cipher.getAuthTag()].map(encode),
    ].join('.');
  }

  /** Throws if the value was altered, or belongs to another user or key. */
  decrypt(stored: string, userId: string): Buffer {
    const [, iv, encrypted, tag] = stored.split('.');
    const version = keyVersionOf(stored);
    if (!version || !iv || !encrypted || !tag) {
      throw new Error('Stored MFA secret has an unknown format');
    }
    // Only the named key is tried: a value never decrypts with another one.
    const decipher = createDecipheriv(
      ALGORITHM,
      this.keyFor(version),
      decode(iv),
      { authTagLength: TAG_BYTES },
    )
      .setAAD(Buffer.from(userId))
      .setAuthTag(decode(tag));
    return Buffer.concat([
      decipher.update(decode(encrypted)),
      decipher.final(),
    ]);
  }

  /** The same secret under the active key, proven to decrypt again. */
  reencrypt(stored: string, userId: string): string {
    const secret = this.decrypt(stored, userId);
    const renewed = this.encrypt(secret, userId);
    const check = this.decrypt(renewed, userId);
    const same =
      check.length === secret.length && timingSafeEqual(check, secret);
    secret.fill(0);
    check.fill(0);
    if (!same) throw new Error('Re-encrypted MFA secret does not match');
    return renewed;
  }

  private keyFor(version: string): Buffer {
    const key = this.keys.get(version);
    if (!key) throw new Error(`No MFA encryption key for version ${version}`);
    return key;
  }
}

/** "v1" for a value encrypted with key version 1, or null if unrecognizable. */
export const keyVersionOf = (stored: string): string | null =>
  /^(v[1-9]\d{0,2})\./.exec(stored)?.[1] ?? null;

const encode = (part: Buffer): string => part.toString('base64url');
const decode = (part: string): Buffer => Buffer.from(part, 'base64url');
