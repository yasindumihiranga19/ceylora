import { HttpException, Logger, UnauthorizedException } from '@nestjs/common';
import {
  ATTEMPT_LIMITS,
  ATTEMPT_WINDOW_MS,
  MAX_TRACKED,
  PasswordAttempts,
} from './password-attempts.js';

const START = new Date('2026-12-22T10:00:00.000Z').getTime();
const EMAIL = 'nimal@ceylora.example';
const LIMIT = ATTEMPT_LIMITS.login;

describe('PasswordAttempts', () => {
  let attempts: PasswordAttempts;
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: START });
    warn = vi
      .spyOn(Logger.prototype, 'warn')
      .mockImplementation(() => undefined);
    attempts = new PasswordAttempts();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const wrong = () => Promise.reject(new UnauthorizedException());
  const right = () => Promise.resolve('session');

  /** The status an attempt ends with. */
  const attempt = (
    check: () => Promise<unknown> = wrong,
    subject = EMAIL,
    scope: Parameters<PasswordAttempts['guard']>[0] = 'login',
  ): Promise<number> =>
    attempts.guard(scope, subject, check).then(
      () => 200,
      (error: HttpException) => error.getStatus(),
    );
  const fail = async (times: number, subject = EMAIL) => {
    for (let i = 0; i < times; i++) await attempt(wrong, subject);
  };

  it('refuses even the right password after the limit, without checking it', async () => {
    await fail(LIMIT);
    const check = vi.fn(right);

    await expect(attempts.guard('login', EMAIL, check)).rejects.toMatchObject({
      response: {
        statusCode: 429,
        error: 'Too Many Requests',
        code: 'TOO_MANY_ATTEMPTS',
        message: 'Too many failed attempts, please try again later',
        retryAfterSeconds: ATTEMPT_WINDOW_MS / 1000,
      },
    });
    expect(check).not.toHaveBeenCalled();
  });

  it('allows the last attempt below the limit', async () => {
    await fail(LIMIT - 1);

    expect(await attempt(right)).toBe(200);
  });

  it('ends one window after the first failure, however often it is tried', async () => {
    await fail(1);
    vi.setSystemTime(START + ATTEMPT_WINDOW_MS - 1);
    await fail(LIMIT * 3);
    expect(await attempt(right)).toBe(429);

    vi.setSystemTime(START + ATTEMPT_WINDOW_MS);
    expect(await attempt(right)).toBe(200);
  });

  it('ends on time even if the server clock was set back', async () => {
    vi.setSystemTime(START + ATTEMPT_WINDOW_MS);
    await fail(1, 'kamala@ceylora.example');
    vi.setSystemTime(START);
    await fail(LIMIT);

    vi.setSystemTime(START + ATTEMPT_WINDOW_MS);
    expect(await attempt(right)).toBe(200);
  });

  it('counts accounts and kinds of attempt separately', async () => {
    await fail(LIMIT);

    expect(await attempt(right, 'kamala@ceylora.example')).toBe(200);
    expect(await attempt(right, EMAIL, 'known device login')).toBe(200);
    expect(await attempt(right, EMAIL, 'password change')).toBe(200);
    expect(await attempt(right)).toBe(429);
  });

  it('gives back a success, but not the failures before it', async () => {
    await fail(LIMIT - 1);
    for (let i = 0; i < 5; i++) expect(await attempt(right)).toBe(200);

    expect(await attempt()).toBe(401);
    expect(await attempt()).toBe(429);
  });

  it('does not count internal errors', async () => {
    const outage = new Error('database down');
    for (let i = 0; i < LIMIT * 2; i++) {
      await expect(
        attempts.guard('login', EMAIL, () => Promise.reject(outage)),
      ).rejects.toBe(outage);
    }

    expect(await attempt(right)).toBe(200);
  });

  it('checks no more than the limit when attempts run in parallel', async () => {
    let checks = 0;
    const slowWrong = async () => {
      checks++;
      await new Promise(setImmediate);
      throw new UnauthorizedException();
    };

    const statuses = await Promise.all(
      Array.from({ length: LIMIT * 3 }, () => attempt(slowWrong)),
    );

    expect(checks).toBe(LIMIT);
    expect(statuses.filter((s) => s === 429)).toHaveLength(LIMIT * 2);
  });

  it('starts afresh when told to, even with an attempt still running', async () => {
    await fail(LIMIT - 1);
    let finish = () => {};
    const running = attempts.guard(
      'login',
      EMAIL,
      () => new Promise<void>((resolve) => (finish = resolve)),
    );

    attempts.forget('login', EMAIL);
    await fail(1);
    finish();
    await running;

    // The old attempt must not be given back to the new count.
    await fail(LIMIT - 1);
    expect(await attempt(right)).toBe(429);
  });

  it('logs a reached limit once, without the address', async () => {
    await fail(LIMIT + 5);

    expect(warn).toHaveBeenCalledTimes(1);
    const logged = String(warn.mock.calls[0][0]);
    expect(logged).toContain('Password attempt limit reached: login');
    expect(logged).not.toContain('nimal');
  });

  /** As if that many other addresses had been tried just now. */
  const fill = (windows: Map<string, unknown>) => {
    const expiresAt = Date.now() + ATTEMPT_WINDOW_MS;
    for (let i = 0; windows.size < MAX_TRACKED; i++) {
      windows.set(`other ${i}`, { count: 1, expiresAt, reported: false });
    }
  };

  it('drops the oldest count first when a flood fills the memory', async () => {
    const { windows } = attempts as unknown as {
      windows: Map<string, unknown>;
    };
    await fail(LIMIT);
    await fail(LIMIT, 'kamala@ceylora.example');
    fill(windows);
    expect(await attempt(right)).toBe(429);

    await attempt(wrong, 'one-more@ceylora.example');

    // A known limitation: it takes 100,000 addresses to gain 20 guesses.
    expect(await attempt(right)).toBe(200);
  });

  it('allows at most two limits around the end of a window', async () => {
    // A known limitation of counting in fixed windows.
    let checked = 0;
    const guess = async (times: number) => {
      for (let i = 0; i < times; i++) if ((await attempt()) === 401) checked++;
    };
    await guess(1);
    vi.setSystemTime(START + ATTEMPT_WINDOW_MS - 1);
    await guess(LIMIT * 2);
    vi.setSystemTime(START + ATTEMPT_WINDOW_MS);
    await guess(LIMIT * 2);

    expect(checked).toBe(LIMIT * 2);
  });

  it('keeps no address, and a bounded number of counts', async () => {
    const { windows } = attempts as unknown as {
      windows: Map<string, unknown>;
    };
    await fail(1);
    expect(JSON.stringify([...windows])).not.toContain('nimal');

    fill(windows);
    for (let i = 0; i < 10; i++) {
      await attempt(wrong, `${i}@ceylora.example`);
    }
    expect(windows.size).toBe(MAX_TRACKED);

    vi.setSystemTime(START + ATTEMPT_WINDOW_MS);
    await attempt();
    expect(windows.size).toBe(1);
  });
});
