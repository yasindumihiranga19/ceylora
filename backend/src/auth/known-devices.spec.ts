import { Logger } from '@nestjs/common';
import type { Request, Response } from 'express';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import {
  DEVICE_COOKIE_NAME,
  DEVICE_COOKIE_TTL_MS,
  KnownDevices,
} from './known-devices.js';

const START = new Date('2026-12-22T10:00:00.000Z').getTime();
const EMAIL = 'nimal@ceylora.example';
const OTHER = 'kamala@ceylora.example';

describe('KnownDevices', () => {
  let prisma: InMemoryPrisma;
  let devices: KnownDevices;
  let error: ReturnType<typeof vi.spyOn>;

  const withSecret = (secret: string) =>
    new KnownDevices(prisma as never, { get: () => secret } as never);

  const addAccount = (email: string) => {
    const user = prisma.insert('user', { email });
    prisma.insert('authAccount', {
      userId: user.id,
      provider: 'EMAIL',
      passwordHash: `hash of ${email}`,
    });
    return user;
  };
  const accountOf = (user: Row) =>
    prisma.rows.authAccount.find((a) => a.userId === user.id)!;
  let owner: Row;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: START });
    error = vi
      .spyOn(Logger.prototype, 'error')
      .mockImplementation(() => undefined);
    prisma = new InMemoryPrisma();
    devices = withSecret('unit-test-secret-that-is-at-least-32-chars');
    owner = addAccount(EMAIL);
    addAccount(OTHER);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  /** The arguments of res.cookie, or undefined if no cookie was set. */
  const cookieFrom = async (remember: (res: Response) => Promise<void>) => {
    const cookie = vi.fn();
    await remember({ cookie } as unknown as Response);
    return cookie.mock.calls[0] as [string, string, object] | undefined;
  };
  const issue = async (from = devices) =>
    (await cookieFrom((res) => from.rememberOwner(res, EMAIL)))![1];
  const isKnown = (value: unknown, email = EMAIL) =>
    devices.isKnown(
      { cookies: { [DEVICE_COOKIE_NAME]: value } } as unknown as Request,
      email,
    );

  it('recognizes the browser for the same account until it expires', async () => {
    const value = await issue();

    expect(await isKnown(value)).toBe(true);
    vi.setSystemTime(START + DEVICE_COOKIE_TTL_MS - 1);
    expect(await isKnown(value)).toBe(true);
    vi.setSystemTime(START + DEVICE_COOKIE_TTL_MS);
    expect(await isKnown(value)).toBe(false);
  });

  it('sets a cookie that scripts and other sites cannot use, without the address', async () => {
    const [name, value, options] = (await cookieFrom((res) =>
      devices.rememberOwner(res, EMAIL),
    ))!;

    expect(name).toBe(DEVICE_COOKIE_NAME);
    expect(options).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/api/auth',
      expires: new Date(START + DEVICE_COOKIE_TTL_MS),
    });
    expect(value).not.toContain('nimal');
    expect(value).not.toContain('hash');
  });

  it('forgets every browser when the password changes, for good', async () => {
    const before = [await issue()];
    vi.setSystemTime(START + 1000);
    before.push(await issue());

    accountOf(owner).passwordHash = 'hash of a new password';

    for (const value of before) expect(await isKnown(value)).toBe(false);
    expect(await isKnown(await issue())).toBe(true);
  });

  it('remembers the browser of a live session only', async () => {
    const session = prisma.insert('session', { userId: owner.id });
    const remember = () =>
      cookieFrom((res) => devices.rememberSession(res, session.id as string));

    expect(await isKnown((await remember())![1])).toBe(true);
    // As a password change does: that browser proved only the old password.
    session.revokedAt = new Date();
    expect(await remember()).toBeUndefined();
    expect(
      await cookieFrom((res) => devices.rememberSession(res, 'unknown')),
    ).toBeUndefined();
  });

  it('does not vouch for another account, or one that does not exist', async () => {
    const value = await issue();

    expect(await isKnown(value, OTHER)).toBe(false);
    expect(await isKnown(value, 'nobody@ceylora.example')).toBe(false);
  });

  it('does the same lookup whether or not the account exists', async () => {
    const value = await issue();
    const lookup = vi.spyOn(
      (prisma as unknown as Row).authAccount,
      'findFirst',
    );

    await isKnown(value);
    await isKnown(value, 'nobody@ceylora.example');

    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it('refuses a changed expiry or signature, and one signed elsewhere', async () => {
    const value = await issue();
    const [expiry, signature] = value.split('.');

    expect(await isKnown(`${Number(expiry) + 1}.${signature}`)).toBe(false);
    expect(await isKnown(`${expiry}.${'A'.repeat(43)}`)).toBe(false);
    expect(await isKnown(await issue(withSecret('x'.repeat(40))))).toBe(false);
  });

  it.each([
    undefined,
    '',
    'garbage',
    '1.2',
    42,
    ['a'],
    `NaN.${'A'.repeat(43)}`,
  ])('refuses %j', async (value) => {
    expect(await isKnown(value)).toBe(false);
  });

  it('copes with a request without cookies', async () => {
    expect(await devices.isKnown({} as Request, EMAIL)).toBe(false);
  });

  it('never fails a sign-in that has already succeeded', async () => {
    vi.spyOn(
      (prisma as unknown as Row).authAccount,
      'findFirst',
    ).mockRejectedValue(new TypeError(`lost ${EMAIL}`));

    expect(
      await cookieFrom((res) => devices.rememberOwner(res, EMAIL)),
    ).toBeUndefined();
    expect(String(error.mock.calls)).toContain('TypeError');
    expect(String(error.mock.calls)).not.toContain('nimal');
  });
});
