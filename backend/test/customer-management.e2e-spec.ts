import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { verify } from 'argon2';
import { setTimeout as delay } from 'node:timers/promises';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { MAX_RESETS_PER_HOUR } from './../src/auth/customer-password.service.js';
import { lockUser } from './../src/auth/lock-user.js';
import { hashPassword } from './../src/auth/password.js';
import { hashSecureToken } from './../src/auth/secure-token.js';
import { SessionService } from './../src/auth/session.service.js';
import { TokenService } from './../src/auth/token.service.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import {
  Mailer,
  type PasswordChangedMessage,
  type PasswordResetMessage,
} from './../src/mail/mailer.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'customers-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';
const NEW_PASSWORD = 'Cardamom#2027';

const sent: PasswordResetMessage[] = [];
const notices: PasswordChangedMessage[] = [];
const noticesTo = ({ email }: { email: string }) =>
  notices.filter((notice) => notice.to === email).length;
const capturingMailer: Mailer = {
  sendPasswordChanged: (message) => {
    notices.push(message);
    return Promise.resolve();
  },
  delivers: true,
  sendRegistrationNotice: () => Promise.resolve(),
  sendAdminSignInLink: () => Promise.resolve(),
  sendEmailVerification: () => Promise.resolve(),
  sendAdminInvitation: () => Promise.resolve(),
  sendPasswordReset: (message) => {
    sent.push(message);
    return Promise.resolve();
  },
};

async function createApp(throttle: boolean) {
  const { AppModule } = await import('./../src/app.module.js');
  let builder = Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(Mailer)
    .useValue(capturingMailer);
  if (!throttle) {
    builder = builder
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true });
  }
  const app = (await builder.compile()).createNestApplication<
    INestApplication<App>
  >({ logger: false });
  configureApp(app);
  await app.init();
  return app;
}

interface TestUser {
  id: string;
  email: string;
}

describe('Customer management (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let passwordHash: string;
  let senior: TestUser;
  let seniorToken: string;
  let juniorToken: string;
  let counter = 0;

  const newEmail = (label = 'user') =>
    `${label}.${Date.now()}.${++counter}@${DOMAIN}`;
  const cleanUp = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  async function createUser(
    role: RoleName = 'CUSTOMER',
    data: { firstName?: string; lastName?: string; email?: string } = {},
  ): Promise<TestUser> {
    const user = await prisma.user.create({
      data: {
        firstName: 'Test',
        email: newEmail(),
        isEmailVerified: true,
        ...data,
        roles: { create: { role: { connect: { name: role } } } },
      },
      select: { id: true, email: true },
    });
    await prisma.authAccount.create({
      data: {
        userId: user.id,
        provider: 'EMAIL',
        providerAccountId: user.id,
        passwordHash,
      },
    });
    return user;
  }
  const adminToken = async ({ id }: TestUser, role: RoleName) => {
    const { sessionId } = await app.get(SessionService).create(id, {});
    const { accessToken } = await app
      .get(TokenService)
      .signAccessToken({ sub: id, sid: sessionId, role, mfa: true });
    return accessToken;
  };

  const call = (
    method: 'get' | 'post' | 'patch',
    path: string,
    token = '',
    body: object = {},
  ) => {
    const req = request(app.getHttpServer())
      [method](`/api/${path}`)
      .set('Authorization', `Bearer ${token}`);
    return method === 'get' ? req : req.send(body);
  };
  const login = ({ email }: TestUser, password = PASSWORD) =>
    call('post', 'auth/login', '', { email, password });
  async function signIn(user: TestUser, password = PASSWORD) {
    const response = await login(user, password).expect(200);
    return {
      token: (response.body as { accessToken: string }).accessToken,
      cookie: response.headers['set-cookie'][0].split(';')[0],
    };
  }
  const refresh = (cookie: string) =>
    call('post', 'auth/refresh').set('Cookie', cookie);
  const liveSessions = ({ id }: TestUser) =>
    prisma.session.count({ where: { userId: id, revokedAt: null } });
  const eventsFor = async ({ id }: TestUser) =>
    prisma.auditLog.findMany({
      where: { targetType: 'USER', targetId: id },
      orderBy: { createdAt: 'asc' },
      select: { action: true, actorUserId: true, metadata: true },
    });

  /** Asks for a link and returns its token. */
  async function resetToken({ email }: TestUser): Promise<string> {
    const before = sent.length;
    await call('post', 'auth/forgot-password', '', { email }).expect(202);
    // The email is sent after the response.
    await vi.waitFor(() => expect(sent.length).toBeGreaterThan(before), 5000);
    expect(sent.at(-1)!.to).toBe(email);
    return new URL(sent.at(-1)!.resetUrl).hash.replace('#token=', '');
  }
  const reset = (token: string, password = NEW_PASSWORD) =>
    call('post', 'auth/reset-password', '', { token, password });

  beforeAll(async () => {
    app = await createApp(false);
    prisma = app.get(PrismaService);
    passwordHash = await hashPassword(PASSWORD);
    await cleanUp();
    senior = await createUser('SENIOR_SUPER_ADMIN');
    seniorToken = await adminToken(senior, 'SENIOR_SUPER_ADMIN');
    juniorToken = await adminToken(
      await createUser('JUNIOR_SUPER_ADMIN'),
      'JUNIOR_SUPER_ADMIN',
    );
  });
  afterAll(async () => {
    await cleanUp();
    await app.close();
  });

  describe('own profile', () => {
    it("reads and updates the caller's profile and nobody else's", async () => {
      const [mine, other] = [await createUser(), await createUser()];
      const { token } = await signIn(mine);

      const read = await call('get', 'customers/me', token).expect(200);
      expect(read.body).toMatchObject({ id: mine.id, email: mine.email });
      expect(JSON.stringify(read.body)).not.toMatch(/hash|password|isActive/i);

      const updated = await call('patch', 'customers/me', token, {
        firstName: 'නිමල්',
        phoneNumber: '+94771234567',
      }).expect(200);
      expect(updated.body).toMatchObject({
        id: mine.id,
        firstName: 'නිමල්',
        phoneNumber: '+94771234567',
      });
      // Naming another account, in any way, does not reach it.
      for (const field of ['id', 'userId', 'email']) {
        await call('patch', 'customers/me', token, {
          firstName: 'Hacked',
          [field]: field === 'email' ? other.email : other.id,
        }).expect(400);
      }
      await call('get', `customers/${other.id}`, token).expect(404);
      await call('get', `admin/customers/${other.id}`, token).expect(403);
      const untouched = await prisma.user.findUniqueOrThrow({
        where: { id: other.id },
      });
      expect(untouched.firstName).toBe('Test');
    });

    it('needs a signed-in customer', async () => {
      await call('get', 'customers/me').expect(401);
      await call('patch', 'customers/me', '', { firstName: 'X' }).expect(401);
      await call('post', 'customers/me/password').expect(401);
      await call('get', 'customers/me', seniorToken).expect(403);
    });
  });

  describe('password change', () => {
    it('ends every session; only the new password signs in', async () => {
      const user = await createUser();
      const [phone, laptop] = [await signIn(user), await signIn(user)];
      const change = (currentPassword: string) =>
        call('post', 'customers/me/password', phone.token, {
          currentPassword,
          newPassword: NEW_PASSWORD,
        });

      await change('Wrong#Pass1').expect(400);
      expect(await liveSessions(user)).toBe(2);
      expect(noticesTo(user)).toBe(0);
      await change(PASSWORD).expect(204);
      expect(noticesTo(user)).toBe(1);

      expect(await liveSessions(user)).toBe(0);
      await call('get', 'customers/me', phone.token).expect(401);
      await refresh(laptop.cookie).expect(401);
      await login(user).expect(401);
      await signIn(user, NEW_PASSWORD);
      expect((await eventsFor(user)).map((e) => e.action)).toEqual([
        'CUSTOMER_PASSWORD_CHANGE_DENIED',
        'CUSTOMER_PASSWORD_CHANGED',
      ]);
    });
  });

  describe('password reset', () => {
    it('resets the password, once, and ends every session', async () => {
      const user = await createUser();
      const session = await signIn(user);
      const token = await resetToken(user);
      const stored = await prisma.passwordResetToken.findFirstOrThrow({
        where: { userId: user.id },
      });
      expect(stored.tokenHash).toBe(hashSecureToken(token));

      await reset(token).expect(200);
      expect(noticesTo(user)).toBe(1);

      const account = await prisma.authAccount.findFirstOrThrow({
        where: { userId: user.id },
      });
      expect(await verify(account.passwordHash!, NEW_PASSWORD)).toBe(true);
      expect(await liveSessions(user)).toBe(0);
      await call('get', 'customers/me', session.token).expect(401);
      await refresh(session.cookie).expect(401);
      await login(user).expect(401);
      await signIn(user, NEW_PASSWORD);

      await reset(token, 'Another#Pass1').expect(400);
      expect(noticesTo(user)).toBe(1);
      await signIn(user, NEW_PASSWORD);
      expect(await eventsFor(user)).toEqual([
        {
          action: 'CUSTOMER_PASSWORD_RESET_REQUESTED',
          actorUserId: null,
          metadata: {},
        },
        {
          action: 'CUSTOMER_PASSWORD_RESET',
          actorUserId: null,
          metadata: { sessionsRevoked: 1 },
        },
      ]);
    });

    it('refuses expired, unknown and malformed tokens', async () => {
      const user = await createUser();
      const token = await resetToken(user);
      await prisma.passwordResetToken.updateMany({
        where: { userId: user.id },
        data: { expiresAt: new Date(Date.now() - 1) },
      });

      const expired = await reset(token).expect(400);
      const unknown = await reset('A'.repeat(43)).expect(400);
      expect(unknown.body).toEqual(expired.body);
      await reset('malformed').expect(400);
      await signIn(user);
    });

    it('answers alike for unknown and admin addresses, and emails neither', async () => {
      const user = await createUser();
      const before = sent.length;
      const ask = (email: string) =>
        call('post', 'auth/forgot-password', '', { email }).expect(202);

      const answers = [
        await ask(newEmail('nobody')),
        await ask(senior.email),
        await ask(user.email),
      ];

      await vi.waitFor(() => expect(sent.length).toBe(before + 1), 5000);
      expect(sent.at(-1)!.to).toBe(user.email);
      for (const { body } of answers) expect(body).toEqual(answers[0].body);
    });

    it('sends one email for simultaneous requests', async () => {
      const user = await createUser();
      const before = sent.length;

      await Promise.all(
        Array.from({ length: 5 }, () =>
          call('post', 'auth/forgot-password', '', { email: user.email }),
        ),
      );

      // All five have run once five locks were taken in turn.
      await vi.waitFor(() => expect(sent.length).toBe(before + 1), 5000);
      await delay(500);
      expect(sent.length).toBe(before + 1);
      expect(
        await prisma.passwordResetToken.count({ where: { userId: user.id } }),
      ).toBe(1);
    });

    it('stops after five emails to one account in an hour', async () => {
      const user = await createUser();
      await prisma.passwordResetToken.createMany({
        data: Array.from({ length: MAX_RESETS_PER_HOUR }, (_, i) => ({
          userId: user.id,
          tokenHash: hashSecureToken(`${user.id}-${i}`),
          expiresAt: new Date(Date.now() + 60_000),
          createdAt: new Date(Date.now() - (i + 2) * 60_000),
        })),
      });
      const before = sent.length;

      await call('post', 'auth/forgot-password', '', {
        email: user.email,
      }).expect(202);
      await delay(500);

      expect(sent.length).toBe(before);
    });

    it('lets one of two simultaneous resets win', async () => {
      const user = await createUser();
      const token = await resetToken(user);
      const passwords = [NEW_PASSWORD, 'Another#Pass1'];

      const results = await Promise.all(passwords.map((p) => reset(token, p)));

      expect(results.map((r) => r.status).toSorted((a, b) => a - b)).toEqual([
        200, 400,
      ]);
      const winner = results.findIndex((r) => r.status === 200);
      await signIn(user, passwords[winner]);
      await login(user, passwords[1 - winner]).expect(401);
    });
  });

  describe('requests racing each other', () => {
    /**
     * Holds the user's lock until every request waits for it, so all of them
     * have finished their earlier checks, then makes a change and lets go.
     */
    async function whileLocked(
      user: TestUser,
      requests: () => request.Test[],
      change: (
        tx: Pick<PrismaService, 'user' | 'authAccount'>,
      ) => unknown = () => undefined,
    ): Promise<request.Response[]> {
      let pending: Promise<request.Response>[] = [];
      await prisma.$transaction(
        async (tx) => {
          await lockUser(tx, user.id);
          pending = requests().map((r) => r.then((response) => response));
          await vi.waitFor(
            async () => {
              const [{ waiting }] = await prisma.$queryRaw<
                { waiting: number }[]
              >`
                SELECT count(*)::int AS waiting FROM pg_stat_activity
                WHERE datname = current_database() AND wait_event_type = 'Lock'`;
              expect(waiting).toBe(pending.length);
            },
            { timeout: 8000, interval: 50 },
          );
          await change(tx);
        },
        { timeout: 10_000 },
      );
      return Promise.all(pending);
    }
    const loginDuring = async (
      user: TestUser,
      change: Parameters<typeof whileLocked>[2],
    ) => (await whileLocked(user, () => [login(user)], change))[0];

    it.each(['reset sent first', 'deactivation sent first'])(
      'a reset and a deactivation leave no session: %s',
      async (order) => {
        const user = await createUser();
        await signIn(user);
        const token = await resetToken(user);
        const racing = () => [
          reset(token),
          call('post', `admin/customers/${user.id}/deactivate`, seniorToken),
        ];

        const responses = await whileLocked(user, () =>
          order === 'reset sent first' ? racing() : racing().toReversed(),
        );

        const [resetDone, deactivated] =
          order === 'reset sent first' ? responses : responses.toReversed();
        expect(deactivated.status).toBe(200);
        expect([200, 400]).toContain(resetDone.status);
        expect(await liveSessions(user)).toBe(0);
        await login(user).expect(401);
        await login(user, NEW_PASSWORD).expect(401);
      },
    );

    it('only one of a reset and a password change wins', async () => {
      const user = await createUser();
      const { token } = await signIn(user);
      const link = await resetToken(user);

      const [resetDone, changed] = await whileLocked(user, () => [
        reset(link, 'Another#Pass1'),
        call('post', 'customers/me/password', token, {
          currentPassword: PASSWORD,
          newPassword: NEW_PASSWORD,
        }),
      ]);

      expect([
        [200, 400],
        [400, 204],
      ]).toContainEqual([resetDone.status, changed.status]);
      expect(await liveSessions(user)).toBe(0);
      const [winner, loser] =
        resetDone.status === 200
          ? ['Another#Pass1', NEW_PASSWORD]
          : [NEW_PASSWORD, 'Another#Pass1'];
      await login(user, loser).expect(401);
      await login(user).expect(401);
      await signIn(user, winner);
    });

    it('a login cannot outlive a password change', async () => {
      const user = await createUser();
      const other = await hashPassword(NEW_PASSWORD);

      const response = await loginDuring(user, (tx) =>
        tx.authAccount.updateMany({
          where: { userId: user.id },
          data: { passwordHash: other },
        }),
      );

      expect(response.status).toBe(401);
      expect(await liveSessions(user)).toBe(0);
    });

    it('a login cannot outlive a deactivation', async () => {
      const user = await createUser();

      const response = await loginDuring(user, (tx) =>
        tx.user.update({ where: { id: user.id }, data: { isActive: false } }),
      );

      expect(response.status).toBe(401);
      expect(await liveSessions(user)).toBe(0);
    });

    it('many logins racing a reset leave no session with the old password', async () => {
      const user = await createUser();
      const token = await resetToken(user);

      await Promise.all([
        ...Array.from({ length: 6 }, () => login(user)),
        reset(token).expect(200),
      ]);

      expect(await liveSessions(user)).toBe(0);
    });
  });

  describe('admin customer management', () => {
    const items = (response: request.Response) =>
      (response.body as { items: TestUser[] }).items.map((c) => c.id);

    it('lists, filters, searches and pages through customers', async () => {
      const tag = `Q${Date.now()}`;
      const first = await createUser('CUSTOMER', {
        firstName: tag,
        lastName: 'Perera',
        email: newEmail('under_score'),
      });
      const second = await createUser('CUSTOMER', {
        firstName: tag,
        lastName: 'Silva',
        email: newEmail('underxscore'),
      });
      const admin = await createUser('JUNIOR_SUPER_ADMIN', { firstName: tag });
      const list = (query: string, token = seniorToken) =>
        call('get', `admin/customers?${query}`, token).expect(200);

      const all = await list(`search=${tag.toLowerCase()}`, juniorToken);
      expect(items(all)).toEqual([second.id, first.id]);
      expect(items(all)).not.toContain(admin.id);
      expect(all.body).toMatchObject({ total: 2, page: 1, pageSize: 20 });
      expect(JSON.stringify(all.body)).not.toMatch(/hash|password/i);
      expect(items(await list(`search=${tag}&page=2&pageSize=1`))).toEqual([
        first.id,
      ]);
      expect(items(await list(`search=${tag}+perera`))).toEqual([first.id]);
      // No contact details in the list, and only whole ones can be searched.
      expect(JSON.stringify(all.body)).not.toMatch(/email"|phoneNumber|@/);
      const exact = encodeURIComponent(first.email.toUpperCase());
      expect(items(await list(`search=${exact}`, juniorToken))).toEqual([
        first.id,
      ]);
      expect(items(await list(`search=${tag}+under_score`))).toEqual([]);
      // Wildcards are ordinary characters.
      expect(items(await list(`search=${tag}+Per_ra`))).toEqual([]);
      expect(items(await list(`search=${tag}+%25`))).toEqual([]);
      expect(items(await list(`search=${tag}+%5C`))).toEqual([]);

      await call(
        'post',
        `admin/customers/${first.id}/deactivate`,
        seniorToken,
      ).expect(200);
      expect(items(await list(`search=${tag}&status=inactive`))).toEqual([
        first.id,
      ]);
      expect(items(await list(`search=${tag}&status=active`))).toEqual([
        second.id,
      ]);
    });

    it('deactivates and activates, ending sessions for good', async () => {
      const user = await createUser();
      const session = await signIn(user);
      const act = (action: string) =>
        call('post', `admin/customers/${user.id}/${action}`, seniorToken);
      const details = await call(
        'get',
        `admin/customers/${user.id}`,
        seniorToken,
      ).expect(200);
      expect(details.body).toMatchObject({ isActive: true, activeSessions: 1 });

      const { body } = await act('deactivate').expect(200);
      expect(body).toMatchObject({ isActive: false, activeSessions: 0 });
      await call('get', 'customers/me', session.token).expect(403);
      await refresh(session.cookie).expect(401);
      await login(user).expect(401);

      await act('activate').expect(200);
      await call('get', 'customers/me', session.token).expect(401);
      await refresh(session.cookie).expect(401);
      const { token } = await signIn(user);
      const revoked = await act('revoke-sessions').expect(200);
      expect(revoked.body).toEqual({ revokedSessions: 1 });
      await call('get', 'customers/me', token).expect(401);

      const events = await eventsFor(user);
      expect(events.map((e) => e.action)).toEqual([
        'CUSTOMER_DETAILS_VIEWED',
        'CUSTOMER_ACCOUNT_DEACTIVATED',
        'CUSTOMER_ACCOUNT_ACTIVATED',
        'CUSTOMER_SESSIONS_REVOKED',
      ]);
      expect(events.every((e) => e.actorUserId === senior.id)).toBe(true);
    });

    it('lets junior admins look but not change, and nobody else in', async () => {
      const user = await createUser();
      const { token } = await signIn(user);
      const path = `admin/customers/${user.id}`;

      await call('get', path, juniorToken).expect(200);
      for (const action of ['activate', 'deactivate', 'revoke-sessions']) {
        await call('post', `${path}/${action}`, juniorToken).expect(403);
        await call('post', `${path}/${action}`, token).expect(403);
        await call('post', `${path}/${action}`).expect(401);
      }
      await call('get', path, token).expect(403);
      await call('get', path).expect(401);
      expect(await liveSessions(user)).toBe(1);
    });

    it('never reaches an admin account', async () => {
      const path = `admin/customers/${senior.id}`;

      await call('get', path, seniorToken).expect(404);
      for (const action of ['activate', 'deactivate', 'revoke-sessions']) {
        await call('post', `${path}/${action}`, seniorToken).expect(404);
      }
      await call('get', 'admin/accounts', seniorToken).expect(200);
    });
  });

  describe('rate limiting', () => {
    let throttled: INestApplication<App>;
    beforeAll(async () => {
      throttled = await createApp(true);
    });
    afterAll(() => throttled.close());

    it('limits forgotten, reset and changed passwords per address', async () => {
      const { token } = await signIn(await createUser());
      const statuses = async (path: string, body: object, count: number) => {
        const results: number[] = [];
        for (let i = 0; i < count; i++) {
          const response = await request(throttled.getHttpServer())
            .post(`/api/${path}`)
            .set('Authorization', `Bearer ${token}`)
            .send(body);
          results.push(response.status);
        }
        return results;
      };

      expect(
        await statuses(
          'auth/forgot-password',
          { email: newEmail('nobody') },
          4,
        ),
      ).toEqual([202, 202, 202, 429]);
      expect(
        await statuses(
          'auth/reset-password',
          { token: 'A'.repeat(43), password: NEW_PASSWORD },
          6,
        ),
      ).toEqual([400, 400, 400, 400, 400, 429]);
      expect(
        await statuses(
          'customers/me/password',
          { currentPassword: 'Wrong#Pass1', newPassword: NEW_PASSWORD },
          6,
        ),
      ).toEqual([400, 400, 400, 400, 400, 429]);
    });
  });
});
