import { Logger } from '@nestjs/common';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import { AuditService } from '../audit/audit.service.js';
import type { PasswordAttempts } from '../auth/password-attempts.js';
import { Signer } from '../auth/signer.js';
import type { AdminSignInLinkMessage } from '../mail/mailer.js';
import {
  INVALID_SIGN_IN_LINK,
  MAX_SIGN_IN_LINKS_PER_HOUR,
  SIGN_IN_LINK_COOLDOWN_MS,
  SIGN_IN_LINK_TTL_MS,
  SignInLinkService,
} from './sign-in-link.service.js';

const START = new Date('2026-12-22T10:00:00.000Z').getTime();
const EMAIL = 'asha@ceylora.example';
const ORIGIN = { ipAddress: '203.0.113.7', userAgent: 'Mozilla/5.0' };
const HOUR_MS = 60 * 60 * 1000;
const config = {
  get: (key: string) =>
    key === 'JWT_ACCESS_SECRET'
      ? 'unit-test-secret-that-is-at-least-32-chars'
      : 'https://ceylora.example/admin/link',
} as never;

describe('SignInLinkService', () => {
  let prisma: InMemoryPrisma;
  let links: SignInLinkService;
  let error: ReturnType<typeof vi.spyOn>;
  let sent: AdminSignInLinkMessage[];
  const mailer = { sendAdminSignInLink: vi.fn() };
  const attempts = { forget: vi.fn() };

  const create = () =>
    new SignInLinkService(
      prisma as never,
      new AuditService(prisma as never),
      mailer as never,
      attempts as unknown as PasswordAttempts,
      config,
    );
  const addUser = (role = 'JUNIOR_SUPER_ADMIN', data: Row = {}) => {
    const user = prisma.insert('user', {
      email: EMAIL,
      isEmailVerified: true,
      ...data,
    });
    const { id: roleId } = prisma.insert('role', { name: role });
    prisma.insert('userRole', { userId: user.id, roleId });
    prisma.insert('authAccount', {
      userId: user.id,
      provider: 'EMAIL',
      passwordHash: 'the stored hash',
    });
    return user;
  };
  const tokenOf = ({ linkUrl }: AdminSignInLinkMessage) =>
    new URL(linkUrl).hash.slice('#token='.length);
  const requested = async () => {
    await links.send(EMAIL, ORIGIN);
    return tokenOf(sent.at(-1)!);
  };
  const use = (token: string) => links.use(token, ORIGIN);
  const actions = () => prisma.rows.auditLog.map((row) => row.action as string);

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: START });
    vi.clearAllMocks();
    error = vi
      .spyOn(Logger.prototype, 'error')
      .mockImplementation(() => undefined);
    prisma = new InMemoryPrisma();
    sent = [];
    mailer.sendAdminSignInLink.mockImplementation(
      (message: AdminSignInLinkMessage) => {
        sent.push(message);
        return Promise.resolve();
      },
    );
    links = create();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it.each(['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'])(
    'emails a %s a link that works once, and records both',
    async (role) => {
      const { id } = addUser(role);
      const token = await requested();

      expect(sent).toEqual([
        {
          to: EMAIL,
          linkUrl: `https://ceylora.example/admin/link#token=${token}`,
          expiresAt: new Date(START + SIGN_IN_LINK_TTL_MS),
        },
      ]);
      expect(token).not.toContain('hash');
      await expect(use(token)).resolves.toBe(EMAIL);
      await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
      expect(prisma.rows.auditLog).toEqual([
        expect.objectContaining({
          action: 'ADMIN_SIGN_IN_LINK_REQUESTED',
          targetId: id as string,
          actorUserId: null,
          metadata: { linkId: token.split('.')[1] },
        }),
        expect.objectContaining({
          action: 'ADMIN_SIGN_IN_LINK_USED',
          targetId: id as string,
          actorUserId: null,
          metadata: { linkId: token.split('.')[1] },
        }),
      ]);
      // What is stored cannot be turned back into the link.
      expect(JSON.stringify(prisma.rows.auditLog)).not.toContain(
        token.split('.')[3],
      );
    },
  );

  it.each([
    ['a customer', 'CUSTOMER', {}],
    ['a disabled admin', 'SENIOR_SUPER_ADMIN', { isActive: false }],
    ['an unverified admin', 'SENIOR_SUPER_ADMIN', { isEmailVerified: false }],
    ['another address', 'SENIOR_SUPER_ADMIN', { email: 'x@ceylora.example' }],
  ])('sends and records nothing for %s', async (_, role, data) => {
    addUser(role, data);
    await links.send(EMAIL, ORIGIN);

    expect(sent).toEqual([]);
    expect(actions()).toEqual([]);
  });

  it('refuses a used link after a restart, even if the clock was set back', async () => {
    addUser();
    const token = await requested();
    await use(token);

    links = create();
    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    vi.setSystemTime(START - HOUR_MS);
    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
  });

  it('spends only the link that was used', async () => {
    addUser();
    const first = await requested();
    vi.setSystemTime(START + SIGN_IN_LINK_COOLDOWN_MS);
    const second = await requested();

    await use(first);
    await expect(use(second)).resolves.toBe(EMAIL);
    await expect(use(first)).rejects.toThrow(INVALID_SIGN_IN_LINK);
  });

  it('checks the account again once it has the lock', async () => {
    const user = addUser();
    const token = await requested();
    // Disabled while this request waited for the row.
    vi.spyOn(prisma, '$queryRaw').mockImplementationOnce(() => {
      user.isActive = false;
      return Promise.resolve([]);
    });

    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    expect(actions()).toEqual(['ADMIN_SIGN_IN_LINK_REQUESTED']);
  });

  it('takes no lock for a link that is not genuine', async () => {
    addUser();
    const token = await requested();
    const lock = vi.spyOn(prisma, '$queryRaw');

    await expect(use(token.slice(0, -43) + 'A'.repeat(43))).rejects.toThrow(
      INVALID_SIGN_IN_LINK,
    );
    expect(lock).not.toHaveBeenCalled();
  });

  it('accepts one of two simultaneous uses, also on two instances', async () => {
    addUser();
    const token = await requested();

    const results = await Promise.allSettled([
      use(token),
      create().use(token, ORIGIN),
    ]);

    expect(results.map((r) => r.status).toSorted()).toEqual([
      'fulfilled',
      'rejected',
    ]);
  });

  it('treats every spelling of a used signature as the same link', async () => {
    addUser();
    const token = await requested();
    await use(token);

    // The last character carries two bits that decoding ignores.
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(token.at(-1)!);
    for (let bits = 0; bits < 4; bits++) {
      const spelling = token.slice(0, -1) + alphabet[(last & ~3) | bits];
      await expect(use(spelling)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    }
  });

  it('refuses expired, altered and foreign links', async () => {
    const user = addUser();
    const token = await requested();
    const [id, link, expiry, signature] = token.split('.');
    const otherId = (uuid: string) =>
      uuid.replace(/^./, (c) => (c === 'a' ? 'b' : 'a'));
    const foreign = new Signer(config, 'ceylora known device').sign(
      user.id as string,
      link,
      Number(expiry),
      'the stored hash',
    );
    for (const wrong of [
      `${id}.${link}.${Number(expiry) + 1}.${signature}`,
      // A used link must not come back under another id.
      `${id}.${otherId(link)}.${expiry}.${signature}`,
      `${otherId(id)}.${link}.${expiry}.${signature}`,
      `${'-'.repeat(36)}.${link}.${expiry}.${signature}`,
      `${id}.${link}.${expiry}.${'A'.repeat(43)}`,
      `${id}.${link}.${expiry}.${foreign}`,
      'garbage',
    ]) {
      await expect(use(wrong)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    }

    vi.setSystemTime(START + SIGN_IN_LINK_TTL_MS);
    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
  });

  it('refuses a link once the admin is disabled or has a new password', async () => {
    const user = addUser();
    const token = await requested();

    user.isActive = false;
    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    user.isActive = true;
    prisma.rows.authAccount[0].passwordHash = 'another hash';
    await expect(use(token)).rejects.toThrow(INVALID_SIGN_IN_LINK);
    prisma.rows.authAccount[0].passwordHash = 'the stored hash';
    await expect(use(token)).resolves.toBe(EMAIL);
  });

  it('sends at most one a minute and five an hour, also when raced', async () => {
    addUser();
    await Promise.all(
      Array.from({ length: 10 }, () => links.send(EMAIL, ORIGIN)),
    );
    expect(sent).toHaveLength(1);

    for (let i = 1; i < 20; i++) {
      vi.setSystemTime(START + i * SIGN_IN_LINK_COOLDOWN_MS);
      await links.send(EMAIL, ORIGIN);
    }
    expect(sent).toHaveLength(MAX_SIGN_IN_LINKS_PER_HOUR);
  });

  it('always leaves a working link, however often strangers ask', async () => {
    addUser();
    for (let minute = 0; minute < 180; minute++) {
      vi.setSystemTime(START + minute * 60_000);
      await links.send(EMAIL, ORIGIN);
      const latest = sent.at(-1)!;
      expect(latest.expiresAt.getTime()).toBeGreaterThan(Date.now());
    }
    await expect(use(tokenOf(sent.at(-1)!))).resolves.toBe(EMAIL);
    expect(sent.length).toBeLessThanOrEqual(3 * MAX_SIGN_IN_LINKS_PER_HOUR);
  });

  it('clears the limit that a stolen cookie can use up, and no other', async () => {
    addUser();
    await use(await requested());

    expect(attempts.forget.mock.calls).toEqual([['known device login', EMAIL]]);
  });

  it('leaves the link usable if its use cannot be recorded', async () => {
    addUser();
    const token = await requested();
    prisma.failNextWrite = 'auditLog';

    await expect(use(token)).rejects.toThrow('Simulated database failure');
    expect(attempts.forget).not.toHaveBeenCalled();
    await expect(use(token)).resolves.toBe(EMAIL);
  });

  it('never rejects or logs the address or link when sending fails', async () => {
    addUser();
    mailer.sendAdminSignInLink.mockRejectedValue(
      new TypeError(`rejected ${EMAIL} #token=secret`),
    );

    await expect(links.send(EMAIL, ORIGIN)).resolves.toBeUndefined();

    const logged = String(error.mock.calls);
    expect(logged).toContain('TypeError');
    expect(logged).not.toMatch(/asha|token/);
  });
});
