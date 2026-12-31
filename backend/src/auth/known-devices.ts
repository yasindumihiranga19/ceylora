import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request, Response } from 'express';
import type { Env } from '../config/env.schema.js';
import { AuthProvider, type Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { authCookieOptions } from './refresh-cookie.js';
import { Signer, SIGNATURE_PATTERN } from './signer.js';

export const DEVICE_COOKIE_NAME = 'ceylora_device';
export const DEVICE_COOKIE_TTL_MS = 90 * 24 * 60 * 60 * 1000;

const COOKIE_PATTERN = new RegExp(`^(\\d{1,15})\\.(${SIGNATURE_PATTERN})$`);

/**
 * Remembers, in a signed cookie, that a browser has proved it belongs to an
 * account: by signing in completely, or with an emailed link.
 *
 * It grants nothing. It only decides which limit counts a wrong password (see
 * PasswordAttempts), so that strangers cannot lock the owner out. It outlives
 * signing out on purpose. All of an account's browsers share one limit, so
 * collecting cookies does not add guesses.
 *
 * The signature covers the stored password hash, so a new password makes the
 * account's earlier cookies worthless, stolen ones included.
 */
@Injectable()
export class KnownDevices {
  private readonly logger = new Logger(KnownDevices.name);
  private readonly signer: Signer;

  constructor(
    private readonly prisma: PrismaService,
    config: ConfigService<Env, true>,
  ) {
    this.signer = new Signer(config, 'ceylora known device');
  }

  /**
   * After a complete sign-in. Does nothing if the session has ended already:
   * a password change ends it, and its browser must not be trusted under the
   * new password.
   */
  rememberSession(res: Response, sessionId: string): Promise<void> {
    return this.remember(res, {
      sessions: { some: { id: sessionId, revokedAt: null } },
    });
  }

  /** After an emailed link has proved that the address is the caller's. */
  rememberOwner(res: Response, email: string): Promise<void> {
    return this.remember(res, { email });
  }

  /** Never rejects: what the caller came for has already succeeded. */
  private async remember(
    res: Response,
    user: Prisma.UserWhereInput,
  ): Promise<void> {
    try {
      // One query, so the hash belongs to the moment the condition held.
      const account = await this.prisma.authAccount.findFirst({
        where: { provider: AuthProvider.EMAIL, user },
        select: { passwordHash: true, user: { select: { email: true } } },
      });
      if (!account?.passwordHash) return;
      const expiresAt = Date.now() + DEVICE_COOKIE_TTL_MS;
      const signature = this.signer.sign(
        expiresAt,
        account.user.email,
        account.passwordHash,
      );
      res.cookie(DEVICE_COOKIE_NAME, `${expiresAt}.${signature}`, {
        ...authCookieOptions,
        expires: new Date(expiresAt),
      });
    } catch (error) {
      const { name, code } = (error ?? {}) as { name?: string; code?: string };
      this.logger.error(
        `Failed to remember a browser: ${name ?? 'unknown error'}, code ${code ?? 'none'}`,
      );
    }
  }

  /**
   * Whether this browser is known for exactly this account and its current
   * password. Does the same work whether or not the account exists.
   */
  async isKnown(req: Request, email: string): Promise<boolean> {
    const cookies = req.cookies as Record<string, unknown> | undefined;
    const value = cookies?.[DEVICE_COOKIE_NAME];
    const [, expiry, signature] =
      COOKIE_PATTERN.exec(typeof value === 'string' ? value : '') ?? [];
    if (!expiry || Number(expiry) <= Date.now()) return false;

    const account = await this.prisma.authAccount.findFirst({
      where: { provider: AuthProvider.EMAIL, user: { email } },
      select: { passwordHash: true },
    });
    const passwordHash = account?.passwordHash ?? '';
    const matches = this.signer.matches(
      signature,
      Number(expiry),
      email,
      passwordHash,
    );
    return matches && passwordHash !== '';
  }
}
