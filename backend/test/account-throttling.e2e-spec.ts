import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { DEVICE_COOKIE_NAME } from './../src/auth/known-devices.js';
import { ATTEMPT_LIMITS } from './../src/auth/password-attempts.js';
import { hashPassword } from './../src/auth/password.js';
import { REFRESH_COOKIE_NAME } from './../src/auth/refresh-cookie.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import {
  type AdminSignInLinkMessage,
  type EmailVerificationMessage,
  Mailer,
  type PasswordResetMessage,
} from './../src/mail/mailer.js';
import { PrismaService } from './../src/prisma/prisma.service.js';
import { codeForKey } from './support/authenticator.js';

/*
 * Password guessing from many addresses. The limits per IP address stay on:
 * the test client is a trusted proxy, so X-Forwarded-For really changes it.
 */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'throttling-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';
const NEW_PASSWORD = 'Cardamom#2027';
const WRONG = 'Wrong#Pass1';
const HOUR_MS = 60 * 60 * 1000;
const LIMIT = ATTEMPT_LIMITS.login;
const INVALID = {
  statusCode: 401,
  message: 'Invalid email or password',
  error: 'Unauthorized',
};

const verifications: EmailVerificationMessage[] = [];
const resets: PasswordResetMessage[] = [];
const links: AdminSignInLinkMessage[] = [];
const mailer: Mailer = {
  delivers: true,
  sendAdminInvitation: () => Promise.resolve(),
  sendPasswordChanged: () => Promise.resolve(),
  sendRegistrationNotice: () => Promise.resolve(),
  sendAdminSignInLink: (message) => {
    links.push(message);
    return Promise.resolve();
  },
  sendEmailVerification: (message) => {
    verifications.push(message);
    return Promise.resolve();
  },
  sendPasswordReset: (message) => {
    resets.push(message);
    return Promise.resolve();
  },
};

// Dozens of real password hashes per test, so slower than the default allows.
describe('Account-based rate limiting (e2e)', { timeout: 60_000 }, () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let passwordHash: string;
  let counter = 0;
  let addresses = 0;

  const newEmail = () => `${Date.now()}.${++counter}@${DOMAIN}`;
  /** An address no request has used yet. */
  const newIp = () => {
    addresses++;
    return `10.${addresses >> 16}.${(addresses >> 8) & 255}.${addresses & 255}`;
  };

  interface Options {
    ip?: string;
    cookie?: string;
    token?: string;
  }
  const post = (
    path: string,
    body: object,
    { ip = newIp(), cookie, token }: Options = {},
  ) => {
    const req = request(app.getHttpServer())
      .post(`/api/${path}`)
      .set('X-Forwarded-For', ip);
    if (cookie) void req.set('Cookie', cookie);
    if (token) void req.set('Authorization', `Bearer ${token}`);
    return req.send(body);
  };
  const login = (email: string, password = PASSWORD, options?: Options) =>
    post('auth/login', { email, password }, options);
  const adminLogin = (email: string, password = PASSWORD, options?: Options) =>
    post('auth/admin/login', { email, password }, options);

  /** Wrong passwords, each from a new address, all at once. */
  const attack = async (email: string, times: number, attempt = login) => {
    const responses = await Promise.all(
      Array.from({ length: times }, () => attempt(email, WRONG)),
    );
    return responses.map((r) => r.status);
  };
  const count = (statuses: number[], wanted: number) =>
    statuses.filter((status) => status === wanted).length;

  const cookieNamed = (name: string, response: request.Response) =>
    ((response.headers['set-cookie'] ?? []) as unknown as string[])
      .find((line) => line.startsWith(`${name}=`))
      ?.split(';')[0];
  const deviceOf = (response: request.Response) =>
    cookieNamed(DEVICE_COOKIE_NAME, response);
  const tokenIn = (url: string) => new URL(url).hash.slice('#token='.length);

  async function createUser(role: RoleName = 'CUSTOMER') {
    const email = newEmail();
    const { id } = await prisma.user.create({
      data: {
        firstName: 'Test',
        email,
        isEmailVerified: true,
        roles: { create: { role: { connect: { name: role } } } },
      },
    });
    await prisma.authAccount.create({
      data: {
        userId: id,
        provider: 'EMAIL',
        providerAccountId: id,
        passwordHash,
      },
    });
    return { id, email };
  }

  const cleanUp = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  /** A server process of its own: shares only the database with others. */
  async function startServer(): Promise<INestApplication<App>> {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(Mailer)
      .useValue(mailer)
      .compile();
    const server = moduleRef.createNestApplication<INestApplication<App>>({
      logger: false,
    });
    configureApp(server);
    await server.init();
    return server;
  }

  beforeAll(async () => {
    vi.stubEnv('TRUST_PROXY', '127.0.0.1,::1');
    app = await startServer();
    prisma = app.get(PrismaService);
    passwordHash = await hashPassword(PASSWORD);
    await cleanUp();
  });
  // A clock that stands still, in the middle of a 30-second TOTP step.
  beforeEach(() => {
    vi.useFakeTimers({
      toFake: ['Date'],
      now: Math.floor(Date.now() / 30_000) * 30_000 + 15_000,
    });
  });
  afterEach(() => {
    vi.useRealTimers();
  });
  afterAll(async () => {
    await cleanUp();
    await app.close();
    vi.unstubAllEnvs();
  });

  describe('customer sign-in', () => {
    it('stops guesses at one account from many addresses, then even the right password', async () => {
      const { id, email } = await createUser();

      const refused = await Promise.all(
        Array.from({ length: LIMIT }, () => login(email, WRONG)),
      );
      expect(refused.map((r) => r.body as unknown)).toEqual(
        Array.from({ length: LIMIT }, () => INVALID),
      );
      const blocked = await login(email).expect(429);

      expect(blocked.body).toEqual({
        statusCode: 429,
        error: 'Too Many Requests',
        code: 'TOO_MANY_ATTEMPTS',
        message: 'Too many failed attempts, please try again later',
        retryAfterSeconds: 3600,
      });
      expect(blocked.headers['set-cookie']).toBeUndefined();
      expect(await prisma.session.count({ where: { userId: id } })).toBe(0);
    });

    it('answers existing, disabled, unverified and unknown addresses alike', async () => {
      const disabled = await createUser();
      await prisma.user.update({
        where: { id: disabled.id },
        data: { isActive: false },
      });
      const unverified = await createUser();
      await prisma.user.update({
        where: { id: unverified.id },
        data: { isEmailVerified: false },
      });
      /** Every answer to more guesses than the limit, in a fixed order. */
      const answersFor = async (email: string, password: string) => {
        const responses = await Promise.all(
          Array.from({ length: LIMIT + 2 }, () => login(email, password)),
        );
        return responses.map((r) => JSON.stringify([r.status, r.body])).sort();
      };
      const { email } = await createUser();
      const existing = await answersFor(email, WRONG);
      expect(existing.filter((a) => a.startsWith('[401'))).toHaveLength(LIMIT);
      expect(existing.filter((a) => a.startsWith('[429'))).toHaveLength(2);

      // The right password: for these accounts it must not show.
      expect(await answersFor(newEmail(), PASSWORD)).toEqual(existing);
      expect(await answersFor(disabled.email, PASSWORD)).toEqual(existing);
      expect(await answersFor(unverified.email, PASSWORD)).toEqual(existing);
    });

    it('counts every spelling of an address together', async () => {
      const { email } = await createUser();
      await attack(email, LIMIT - 2);
      await login(email.toUpperCase(), WRONG).expect(401);
      await login(`  ${email} `, WRONG).expect(401);

      await login(email).expect(429);
    });

    it('checks exactly the limit when guesses arrive together', async () => {
      const { email } = await createUser();

      const statuses = await attack(email, LIMIT * 2);

      expect(count(statuses, 401)).toBe(LIMIT);
      expect(count(statuses, 429)).toBe(LIMIT);
    });

    it('ends after an hour, even if the attack never paused', async () => {
      const { email } = await createUser();
      await attack(email, LIMIT);
      vi.setSystemTime(Date.now() + HOUR_MS - 1000);
      await attack(email, LIMIT);
      const blocked = await login(email).expect(429);
      expect(blocked.body).toMatchObject({ retryAfterSeconds: 1 });

      vi.setSystemTime(Date.now() + 1000);
      await login(email).expect(200);
    });

    it('does not give an attacker a fresh start when the owner signs in', async () => {
      const { email } = await createUser();
      await attack(email, LIMIT - 1);
      await login(email).expect(200);

      const statuses = await attack(email, 3);

      expect(count(statuses, 401)).toBe(1);
    });

    it('still limits each address first', async () => {
      const ip = newIp();
      for (let i = 0; i < 5; i++) {
        await login(newEmail(), WRONG, { ip }).expect(401);
      }

      const blocked = await login(newEmail(), WRONG, { ip }).expect(429);

      expect(blocked.headers['retry-after']).toBeDefined();
      expect(blocked.body).not.toHaveProperty('code');
    });
  });

  describe('the owner is not locked out', () => {
    it('lets a browser used before sign in during an attack', async () => {
      const { email } = await createUser();
      const cookie = deviceOf(await login(email).expect(200));
      await attack(email, LIMIT + 5);

      await login(email).expect(429);
      await login(email, PASSWORD, { cookie }).expect(200);
    });

    it('limits that browser as well', async () => {
      const { email } = await createUser();
      const cookie = deviceOf(await login(email).expect(200));
      for (let i = 0; i < ATTEMPT_LIMITS['known device login']; i++) {
        await login(email, WRONG, { cookie }).expect(401);
      }

      await login(email, PASSWORD, { cookie }).expect(429);
    });

    it("does not accept another account's or a forged cookie", async () => {
      const { email } = await createUser();
      const attacker = await createUser();
      const cookie = deviceOf(await login(attacker.email).expect(200));
      await attack(email, LIMIT);

      await login(email, WRONG, { cookie }).expect(429);
      await login(email, WRONG, {
        cookie: `${DEVICE_COOKIE_NAME}=9999999999999.${'A'.repeat(43)}`,
      }).expect(429);
    });

    it('gives no access by itself', async () => {
      const { email } = await createUser();
      const cookie = deviceOf(await login(email).expect(200));

      await post('auth/refresh', {}, { cookie }).expect(401);
      await login(email, WRONG, { cookie }).expect(401);
      await request(app.getHttpServer())
        .get('/api/customers/me')
        .set('Authorization', `Bearer ${cookie?.split('=')[1]}`)
        .expect(401);
    });

    it('lets the owner back in with a password reset, from a new browser', async () => {
      const { email } = await createUser();
      await attack(email, LIMIT + 1);
      await post('auth/forgot-password', { email }).expect(202);
      const reset = await vi.waitFor(() => {
        const message = resets.find((m) => m.to === email);
        if (!message) throw new Error('No reset email');
        return message;
      });

      const response = await post('auth/reset-password', {
        token: tokenIn(reset.resetUrl),
        password: NEW_PASSWORD,
      }).expect(200);
      // The attack goes on.
      await attack(email, LIMIT + 1);

      await login(email, NEW_PASSWORD).expect(429);
      await login(email, NEW_PASSWORD, {
        cookie: deviceOf(response),
      }).expect(200);
    });

    it('lets a new customer in whose address was attacked beforehand', async () => {
      const email = newEmail();
      await attack(email, LIMIT + 1);
      await post('auth/register', { firstName: 'Test', email }).expect(202);
      const message = await vi.waitFor(() => {
        const found = verifications.find((m) => m.to === email);
        if (!found) throw new Error('No verification email');
        return found;
      });

      const response = await post('auth/verify-email', {
        token: tokenIn(message.verificationUrl),
        password: PASSWORD,
      }).expect(200);

      await login(email, PASSWORD, { cookie: deviceOf(response) }).expect(200);
    });
  });

  describe('remembered browsers and the current password', () => {
    /** Whether the cookie still counts, while strangers use up the limit. */
    const stillKnown = async (
      email: string,
      password: string,
      cookie?: string,
    ) => {
      await attack(email, LIMIT);
      await login(email, password).expect(429);
      return (await login(email, password, { cookie })).status === 200;
    };

    it('forgets them when the customer changes the password', async () => {
      const { email } = await createUser();
      const signedIn = await login(email).expect(200);
      const { accessToken } = signedIn.body as { accessToken: string };
      await post(
        'customers/me/password',
        { currentPassword: PASSWORD, newPassword: NEW_PASSWORD },
        { token: accessToken },
      ).expect(204);
      const renewed = deviceOf(await login(email, NEW_PASSWORD).expect(200));

      const old = deviceOf(signedIn);
      expect(await stillKnown(email, NEW_PASSWORD, old)).toBe(false);
      await login(email, NEW_PASSWORD, { cookie: renewed }).expect(200);
    });

    it('forgets them when the password is reset, except the one that did it', async () => {
      const { email } = await createUser();
      const old = deviceOf(await login(email).expect(200));
      await post('auth/forgot-password', { email }).expect(202);
      const reset = await vi.waitFor(() => {
        const message = resets.find((m) => m.to === email);
        if (!message) throw new Error('No reset email');
        return message;
      });
      const response = await post('auth/reset-password', {
        token: tokenIn(reset.resetUrl),
        password: NEW_PASSWORD,
      }).expect(200);

      expect(await stillKnown(email, NEW_PASSWORD, old)).toBe(false);
      await login(email, NEW_PASSWORD, {
        cookie: deviceOf(response),
      }).expect(200);
    });

    it('gives a disabled account nothing, and survives ended sessions', async () => {
      const { id, email } = await createUser();
      const cookie = deviceOf(await login(email).expect(200));
      const setActive = (isActive: boolean) =>
        prisma.user.update({ where: { id }, data: { isActive } });

      await setActive(false);
      const refused = await login(email, PASSWORD, { cookie }).expect(401);
      expect(refused.body).toEqual(INVALID);
      await setActive(true);
      // Ending sessions leaves the password, and so the browser, as it was.
      await prisma.session.updateMany({
        where: { userId: id },
        data: { revokedAt: new Date() },
      });
      expect(await stillKnown(email, PASSWORD, cookie)).toBe(true);
    });

    it("gives all of an account's browsers one limit together", async () => {
      const { email } = await createUser();
      const cookies = [
        deviceOf(await login(email).expect(200)),
        deviceOf(await login(email).expect(200)),
        deviceOf(await login(email).expect(200)),
      ];

      const responses = await Promise.all(
        Array.from({ length: LIMIT * 2 }, (_, i) =>
          login(email, WRONG, { cookie: cookies[i % cookies.length] }),
        ),
      );

      expect(
        count(
          responses.map((r) => r.status),
          401,
        ),
      ).toBe(ATTEMPT_LIMITS['known device login']);
    });
  });

  describe('admin sign-in link', () => {
    const askForLink = async (email: string) => {
      const before = links.length;
      const response = await post('auth/admin/sign-in-link', { email });
      expect(response.status).toBe(202);
      return vi.waitFor(() => {
        const message = links.slice(before).find((m) => m.to === email);
        if (!message) throw new Error('No sign-in link');
        return message;
      });
    };
    const open = (token: string) =>
      post('auth/admin/sign-in-link/use', { token });
    const openOn = (server: INestApplication<App>, token: string) =>
      request(server.getHttpServer())
        .post('/api/auth/admin/sign-in-link/use')
        .set('X-Forwarded-For', newIp())
        .send({ token });
    const usesOf = (id: string) =>
      prisma.auditLog.findMany({
        where: { targetId: id, action: 'ADMIN_SIGN_IN_LINK_USED' },
      });

    it('lets an admin in on a new browser while one address keeps attacking', async () => {
      const { id, email } = await createUser('SENIOR_SUPER_ADMIN');
      const ip = newIp();
      const attackForMinutes = async (minutes: number) => {
        for (let minute = 0; minute < minutes; minute++) {
          await Promise.all(
            Array.from({ length: 5 }, () => adminLogin(email, WRONG, { ip })),
          );
          vi.setSystemTime(Date.now() + 61_000);
        }
      };
      // The attack: a single address, within its own limit, for over an hour.
      await attackForMinutes(65);
      await attackForMinutes(4);
      await adminLogin(email).expect(429);

      const { linkUrl } = await askForLink(email);
      const opened = await open(tokenIn(linkUrl)).expect(200);

      // Opening it signs nobody in.
      expect(cookieNamed(REFRESH_COOKIE_NAME, opened)).toBeUndefined();
      expect(opened.body).toEqual({ message: expect.any(String) as string });
      expect(await prisma.session.count({ where: { userId: id } })).toBe(0);
      const cookie = deviceOf(opened);
      await adminLogin(email, WRONG, { cookie }).expect(401);
      const known = await adminLogin(email, PASSWORD, { cookie }).expect(200);
      expect(known.body).toMatchObject({ status: 'MFA_ENROLLMENT_REQUIRED' });
      expect(known.body).not.toHaveProperty('accessToken');
      await adminLogin(email).expect(429);

      expect(
        await prisma.auditLog.findMany({
          where: { targetId: id },
          orderBy: { createdAt: 'asc' },
          select: { action: true, actorUserId: true },
        }),
      ).toEqual([
        { action: 'ADMIN_SIGN_IN_LINK_REQUESTED', actorUserId: null },
        { action: 'ADMIN_SIGN_IN_LINK_USED', actorUserId: null },
      ]);
    });

    it('recovers an admin whose stolen cookie is used to block them', async () => {
      const { email } = await createUser('JUNIOR_SUPER_ADMIN');
      const cookie = deviceOf(
        await open(tokenIn((await askForLink(email)).linkUrl)).expect(200),
      );
      await attack(email, LIMIT, adminLogin);
      await Promise.all(
        Array.from({ length: LIMIT }, () =>
          adminLogin(email, WRONG, { cookie }),
        ),
      );
      await adminLogin(email, PASSWORD, { cookie }).expect(429);

      vi.setSystemTime(Date.now() + 61_000);
      const opened = await open(
        tokenIn((await askForLink(email)).linkUrl),
      ).expect(200);

      await adminLogin(email, PASSWORD, { cookie: deviceOf(opened) }).expect(
        200,
      );
    });

    it('works once, also when opened twice at the same time', async () => {
      const { email } = await createUser('JUNIOR_SUPER_ADMIN');
      const token = tokenIn((await askForLink(email)).linkUrl);

      const responses = await Promise.all([open(token), open(token)]);

      expect(responses.map((r) => r.status).toSorted((a, b) => a - b)).toEqual([
        200, 400,
      ]);
      const again = await open(token).expect(400);
      expect(deviceOf(again)).toBeUndefined();
    });

    it('stays used after the server restarts', async () => {
      const { id, email } = await createUser('SENIOR_SUPER_ADMIN');
      const token = tokenIn((await askForLink(email)).linkUrl);
      const unused = await createUser('JUNIOR_SUPER_ADMIN');
      const fresh = tokenIn((await askForLink(unused.email)).linkUrl);

      const before = await startServer();
      await openOn(before, token).expect(200);
      await before.close();
      const after = await startServer();
      try {
        const replayed = await openOn(after, token);
        expect(replayed.status).toBe(400);
        expect(replayed.headers['set-cookie']).toBeUndefined();
        expect(await usesOf(id)).toHaveLength(1);
        // A restart costs nobody a link that was not used.
        await openOn(after, fresh).expect(200);
      } finally {
        await after.close();
      }
    });

    it('is used once when opened many times at once on several servers', async () => {
      const { id, email } = await createUser('JUNIOR_SUPER_ADMIN');
      const token = tokenIn((await askForLink(email)).linkUrl);
      const other = await startServer();
      try {
        const responses = await Promise.all(
          Array.from({ length: 20 }, (_, i) =>
            openOn(i % 2 ? app : other, token),
          ),
        );

        const statuses = responses.map((r) => r.status);
        expect(count(statuses, 200)).toBe(1);
        expect(count(statuses, 400)).toBe(19);
        expect(responses.filter((r) => deviceOf(r))).toHaveLength(1);
        expect(await usesOf(id)).toHaveLength(1);
      } finally {
        await other.close();
      }
    });

    it('works for an hour at most', async () => {
      const { email } = await createUser('JUNIOR_SUPER_ADMIN');
      const { linkUrl, expiresAt } = await askForLink(email);
      const token = tokenIn(linkUrl);
      expect(expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(HOUR_MS);

      vi.setSystemTime(expiresAt);
      await open(token).expect(400);
      vi.setSystemTime(expiresAt.getTime() - 1);
      await open(token).expect(200);
    });

    it('keeps no part of the token that could open it', async () => {
      const { id, email } = await createUser('JUNIOR_SUPER_ADMIN');
      const token = tokenIn((await askForLink(email)).linkUrl);
      await open(token).expect(200);

      const records = await prisma.auditLog.findMany({
        where: { targetId: id },
      });
      const signature = token.split('.').at(-1)!;
      expect(signature).toHaveLength(43);
      expect(records).toHaveLength(2);
      expect(JSON.stringify(records)).not.toContain(signature);
    });

    it('answers alike for everyone, and writes only to admins', async () => {
      const admin = await createUser('JUNIOR_SUPER_ADMIN');
      const customer = await createUser();
      const before = links.length;
      const answers = [];
      for (const email of [customer.email, newEmail(), admin.email]) {
        const { status, body, headers } = await post(
          'auth/admin/sign-in-link',
          {
            email,
          },
        );
        answers.push([status, body, headers['set-cookie']]);
      }

      expect(answers[0]).toEqual([
        202,
        { message: expect.any(String) as string },
        undefined,
      ]);
      expect(answers[1]).toEqual(answers[0]);
      expect(answers[2]).toEqual(answers[0]);
      await vi.waitFor(() => {
        expect(links.slice(before).map((m) => m.to)).toEqual([admin.email]);
      });
    });

    it('limits how often one address can ask', async () => {
      const ip = newIp();
      const ask = () =>
        post('auth/admin/sign-in-link', { email: newEmail() }, { ip });
      for (let i = 0; i < 3; i++) await ask().expect(202);
      await ask().expect(429);
    });
  });

  describe('admin sign-in', () => {
    async function enroll() {
      const admin = await createUser('JUNIOR_SUPER_ADMIN');
      const password = await adminLogin(admin.email).expect(200);
      const { challengeToken } = password.body as { challengeToken: string };
      const setup = await post('auth/admin/mfa/setup', {
        challengeToken,
      }).expect(200);
      const key = (setup.body as { manualEntryKey: string }).manualEntryKey;
      const activation = await post('auth/admin/mfa/activate', {
        challengeToken,
        code: codeForKey(key, -1),
      }).expect(200);
      const { recoveryCodes } = activation.body as { recoveryCodes: string[] };
      return {
        ...admin,
        key,
        password,
        recoveryCodes,
        cookie: deviceOf(activation),
      };
    }

    it('stops guesses from many addresses and opens no challenge', async () => {
      const { id, email } = await createUser('SENIOR_SUPER_ADMIN');

      const statuses = await attack(email, LIMIT, adminLogin);
      const blocked = await adminLogin(email).expect(429);

      expect(count(statuses, 401)).toBe(LIMIT);
      expect(blocked.body).toMatchObject({ code: 'TOO_MANY_ATTEMPTS' });
      expect(
        await prisma.adminLoginChallenge.count({ where: { userId: id } }),
      ).toBe(0);

      vi.setSystemTime(Date.now() + HOUR_MS);
      await adminLogin(email).expect(200);
    });

    it('answers unknown addresses and customers like admins', async () => {
      const customer = await createUser();
      for (const email of [newEmail(), customer.email]) {
        const statuses = await attack(email, LIMIT + 1, adminLogin);
        expect(count(statuses, 401)).toBe(LIMIT);
        expect(count(statuses, 429)).toBe(1);
      }
    });

    it('shares one limit between both sign-in routes', async () => {
      const admin = await createUser('JUNIOR_SUPER_ADMIN');
      await attack(admin.email, LIMIT / 2, login);
      await attack(admin.email, LIMIT / 2, adminLogin);

      await adminLogin(admin.email).expect(429);
      await login(admin.email).expect(429);
    });

    it('remembers a browser only after MFA, and still asks it for MFA', async () => {
      const { id, email, key, password, cookie } = await enroll();
      expect(password.headers['set-cookie']).toBeUndefined();
      const sessions = () => prisma.session.count({ where: { userId: id } });
      const before = await sessions();
      await attack(email, LIMIT, adminLogin);
      await adminLogin(email).expect(429);

      const known = await adminLogin(email, PASSWORD, { cookie }).expect(200);

      expect(known.body).toEqual({
        status: 'MFA_REQUIRED',
        challengeToken: expect.any(String) as string,
        expiresIn: 300,
      });
      expect(known.headers['set-cookie']).toBeUndefined();
      expect(await sessions()).toBe(before);

      const { challengeToken } = known.body as { challengeToken: string };
      const signedIn = await post('auth/admin/mfa/verify', {
        challengeToken,
        code: codeForKey(key),
      }).expect(200);
      expect(cookieNamed(REFRESH_COOKIE_NAME, signedIn)).toBeDefined();
      expect(await sessions()).toBe(before + 1);
    });

    it('remembers a browser that signed in with a recovery code', async () => {
      const { email, recoveryCodes } = await enroll();
      const { body } = await adminLogin(email).expect(200);
      const { challengeToken } = body as { challengeToken: string };
      const recovered = await post('auth/admin/mfa/recover', {
        challengeToken,
        recoveryCode: recoveryCodes[0],
      }).expect(200);
      await attack(email, LIMIT, adminLogin);

      await adminLogin(email).expect(429);
      await adminLogin(email, PASSWORD, {
        cookie: deviceOf(recovered),
      }).expect(200);
    });

    it('still locks MFA after five wrong codes, known browser or not', async () => {
      const { email, key, cookie } = await enroll();
      const { body } = await adminLogin(email, PASSWORD, { cookie });
      const { challengeToken } = body as { challengeToken: string };
      const wrongCode = codeForKey(key, 100);

      for (let i = 0; i < 5; i++) {
        await post(
          'auth/admin/mfa/verify',
          { challengeToken, code: wrongCode },
          { cookie },
        ).expect(401);
      }

      const locked = await post(
        'auth/admin/mfa/verify',
        { challengeToken, code: codeForKey(key) },
        { cookie },
      ).expect(429);
      expect(locked.body).toMatchObject({ code: 'MFA_LOCKED' });
    });
  });

  describe('changing the password', () => {
    const CHANGE_LIMIT = ATTEMPT_LIMITS['password change'];
    const change = (token: string, currentPassword: string) =>
      post(
        'customers/me/password',
        { currentPassword, newPassword: NEW_PASSWORD },
        { token },
      );
    const signIn = async (email: string) => {
      const { body } = await login(email).expect(200);
      return (body as { accessToken: string }).accessToken;
    };

    it('stops guesses at the current password, for an hour, from any address', async () => {
      const { id, email } = await createUser();
      const token = await signIn(email);

      const statuses = await Promise.all(
        Array.from({ length: CHANGE_LIMIT * 2 }, () => change(token, WRONG)),
      );
      expect(statuses.filter((r) => r.status === 400)).toHaveLength(
        CHANGE_LIMIT,
      );
      const blocked = await change(token, PASSWORD).expect(429);
      expect(blocked.body).toMatchObject({ code: 'TOO_MANY_ATTEMPTS' });
      // Nothing changed: the owner still signs in, and elsewhere too.
      const live = { where: { userId: id, revokedAt: null } };
      expect(await prisma.session.count(live)).toBe(1);

      vi.setSystemTime(Date.now() + HOUR_MS);
      await change(await signIn(email), PASSWORD).expect(204);
      expect(await prisma.session.count(live)).toBe(0);
      await login(email).expect(401);
      await login(email, NEW_PASSWORD).expect(200);
    });

    it('is not blocked by strangers guessing at sign-in', async () => {
      const { email } = await createUser();
      const token = await signIn(email);
      await attack(email, LIMIT + 1);

      await change(token, PASSWORD).expect(204);
    });
  });
});
