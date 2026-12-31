import { HttpException, HttpStatus, Injectable, Logger } from '@nestjs/common';
import { createHash } from 'node:crypto';

export const ATTEMPT_WINDOW_MS = 60 * 60 * 1000;

/**
 * Failures allowed per account and window, from any number of addresses. The
 * limits per IP address (throttling.ts) apply first.
 */
export const ATTEMPT_LIMITS = {
  /** Customer and admin sign-in together, so neither adds guesses to the other. */
  login: 20,
  /**
   * Sign-in from a browser this account has used (see KnownDevices). Counted
   * apart, so strangers who use up the limit above do not lock the owner out.
   */
  'known device login': 20,
  /** Lower: only someone who is signed in can try. */
  'password change': 10,
} as const;

export type AttemptScope = keyof typeof ATTEMPT_LIMITS;

/** Bounds memory while someone invents addresses: about 20 MB. */
export const MAX_TRACKED = 100_000;

interface Window {
  count: number;
  expiresAt: number;
  reported: boolean;
}

/** The same for every account, whether or not it exists. */
const tooManyAttempts = (remainingMs: number) =>
  new HttpException(
    {
      statusCode: 429,
      error: 'Too Many Requests',
      code: 'TOO_MANY_ATTEMPTS',
      message: 'Too many failed attempts, please try again later',
      retryAfterSeconds: Math.ceil(remainingMs / 1000),
    },
    HttpStatus.TOO_MANY_REQUESTS,
  );

/**
 * Limits password guessing per account. A limit always ends by itself, one
 * window after the first failure: refused attempts do not extend it.
 *
 * Counts are kept in this process's memory, like the limits per IP address: a
 * restart clears them, and several instances would each allow the full limit.
 */
@Injectable()
export class PasswordAttempts {
  private readonly logger = new Logger(PasswordAttempts.name);
  /** Every window is equally long, so the oldest entry expires first. */
  private readonly windows = new Map<string, Window>();

  /**
   * Runs a password check. `check` must throw an HttpException for every
   * refusal: that is what counts as a failure. A success or an internal error
   * gives back its own attempt, and nothing else: signing in does not grant
   * whoever is guessing a fresh start.
   *
   * `subject` must be exactly what identifies the account in `check`.
   */
  async guard<T>(
    scope: AttemptScope,
    subject: string,
    check: () => Promise<T>,
  ): Promise<T> {
    const giveBack = this.reserve(scope, subject);
    try {
      const result = await check();
      giveBack();
      return result;
    } catch (error) {
      if (!(error instanceof HttpException)) giveBack();
      throw error;
    }
  }

  /** For a password that was just replaced: earlier guesses are worthless. */
  forget(scope: AttemptScope, subject: string): void {
    this.windows.delete(keyOf(scope, subject));
  }

  /**
   * Counts an attempt before its password is checked, so parallel guesses
   * cannot exceed the limit. Has no await in it, and is therefore atomic.
   */
  private reserve(scope: AttemptScope, subject: string): () => void {
    const now = Date.now();
    this.removeExpired(now);

    const key = keyOf(scope, subject);
    let window = this.windows.get(key);
    // removeExpired can miss it if the server's clock was ever set back.
    if (!window || window.expiresAt <= now) window = this.open(key, now);
    if (window.count >= ATTEMPT_LIMITS[scope]) {
      if (!window.reported) {
        window.reported = true;
        // Part of the key only: an address does not belong in the log.
        this.logger.warn(
          `Password attempt limit reached: ${scope}, account key ${key.slice(0, 12)}`,
        );
      }
      throw tooManyAttempts(window.expiresAt - now);
    }

    window.count++;
    return () => {
      window.count--;
      if (window.count === 0 && this.windows.get(key) === window) {
        this.windows.delete(key);
      }
    };
  }

  private open(key: string, now: number): Window {
    // Deleted first, so that a new window always goes to the end.
    this.windows.delete(key);
    if (this.windows.size >= MAX_TRACKED) {
      const [oldest] = this.windows.keys();
      this.windows.delete(oldest);
    }
    const window = {
      count: 0,
      expiresAt: now + ATTEMPT_WINDOW_MS,
      reported: false,
    };
    this.windows.set(key, window);
    return window;
  }

  private removeExpired(now: number): void {
    for (const [key, { expiresAt }] of this.windows) {
      if (expiresAt > now) return;
      this.windows.delete(key);
    }
  }
}

/** Of fixed length, and keeps addresses out of memory dumps. */
const keyOf = (scope: AttemptScope, subject: string): string =>
  createHash('sha256').update(`${scope}\0${subject}`).digest('hex');
