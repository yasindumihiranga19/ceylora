import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash } from 'argon2';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { AuthService } from './../src/auth/auth.service.js';
import { EmailVerificationService } from './../src/auth/email-verification.service.js';
import { REFRESH_COOKIE_NAME } from './../src/auth/refresh-cookie.js';
import {
  generateSecureToken,
  hashSecureToken,
} from './../src/auth/secure-token.js';
import { TokenService } from './../src/auth/token.service.js';
import {
  type EmailVerificationMessage,
  Mailer,
  type PasswordResetMessage,
} from './../src/mail/mailer.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';
const ALLOWED_ORIGIN = 'http://localhost:5173';
const DAY_MS = 24 * 60 * 60 * 1000;
const ADMIN_ROLES = ['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'] as const;

/** Captures verification emails instead of sending them. */
const sentEmails: EmailVerificationMessage[] = [];
const sentNotices: string[] = [];
const sentResets: PasswordResetMessage[] = [];
const capturingMailer: Mailer = {
  delivers: true,
  sendAdminSignInLink: () => Promise.resolve(),
  sendRegistrationNotice: (message) => {
    sentNotices.push(message.to);
    return Promise.resolve();
  },
  sendAdminInvitation: () => Promise.resolve(),
  sendPasswordReset: (message) => {
    sentResets.push(message);
    return Promise.resolve();
  },
  sendPasswordChanged: () => Promise.resolve(),
  sendEmailVerification: (message) => {
    sentEmails.push(message);
    return Promise.resolve();
  },
};

let counter = 0;
const uniqueEmail = (label: string) =>
  `${label}.${Date.now()}.${++counter}@${DOMAIN}`;

const setCookies = (response: request.Response): string[] => {
  const header = response.headers['set-cookie'] as unknown;
  if (Array.isArray(header)) return header as string[];
  return typeof header === 'string' ? [header] : [];
};

/** The Set-Cookie line for the refresh cookie, if any. */
const refreshSetCookie = (response: request.Response): string | undefined =>
  setCookies(response).find((c) => c.startsWith(`${REFRESH_COOKIE_NAME}=`));

/** The raw refresh token value from a response's Set-Cookie header. */
const refreshTokenFrom = (response: request.Response): string => {
  const line = refreshSetCookie(response);
  if (!line) throw new Error('No refresh cookie was set');
  return decodeURIComponent(line.split(';')[0].split('=').slice(1).join('='));
};

/** The token in the fragment of an emailed link. */
const tokenIn = (url: string) => new URL(url).hash.slice('#token='.length);

const cookieHeader = (token: string) => `${REFRESH_COOKIE_NAME}=${token}`;

async function createApp(options: { throttle: boolean }) {
  let builder = Test.createTestingModule({
    imports: [(await import('./../src/app.module.js')).AppModule],
  })
    .overrideProvider(Mailer)
    .useValue(capturingMailer);
  if (!options.throttle) {
    builder = builder
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true });
  }
  const moduleRef = await builder.compile();
  const app = moduleRef.createNestApplication<INestApplication<App>>();
  configureApp(app);
  await app.init();
  return app;
}

describe('Customer authentication (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let tokens: TokenService;

  const http = () => request(app.getHttpServer());

  const deleteTestUsers = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  /** Waits for the newest verification link sent to an address. */
  const linkFor = (email: string) =>
    vi.waitFor(() => {
      const message = sentEmails.filter((m) => m.to === email).at(-1);
      if (!message) throw new Error(`No verification email for ${email}`);
      return tokenIn(message.verificationUrl);
    });

  const verifyEmail = (token: string, password = PASSWORD) =>
    http().post('/api/auth/verify-email').send({ token, password });

  /** Registers a customer and, unless told otherwise, verifies the email. */
  async function createCustomer(
    label: string,
    { verify = true } = {},
  ): Promise<string> {
    const email = uniqueEmail(label);
    await http()
      .post('/api/auth/register')
      .send({ firstName: 'E2E', email })
      .expect(202);
    const token = await linkFor(email);
    if (verify) await verifyEmail(token).expect(200);
    return email;
  }

  const login = (email: string, password = PASSWORD) =>
    http()
      .post('/api/auth/login')
      .set('User-Agent', 'ceylora-e2e')
      .send({ email, password });

  const refresh = (token?: string) => {
    const req = http().post('/api/auth/refresh');
    return token ? req.set('Cookie', cookieHeader(token)) : req;
  };

  const sessionOf = (token: string) =>
    prisma.session.findUniqueOrThrow({ where: { id: token.split('.')[0] } });

  beforeAll(async () => {
    vi.stubEnv('CORS_ORIGINS', ALLOWED_ORIGIN);
    app = await createApp({ throttle: false });
    prisma = app.get(PrismaService);
    tokens = app.get(TokenService);

    // Migrations create the roles; this restores any that were removed.
    for (const name of ['CUSTOMER', ...ADMIN_ROLES] as const) {
      await prisma.role.upsert({
        where: { name },
        create: { name },
        update: {},
      });
    }
    await deleteTestUsers();
  });

  afterAll(async () => {
    await deleteTestUsers();
    await app.close();
    vi.unstubAllEnvs();
  });

  describe('POST /api/auth/login', () => {
    let verifiedEmail: string;

    beforeAll(async () => {
      verifiedEmail = await createCustomer('login');
    });

    it('logs in a verified customer: access token in the body, refresh token in a secure cookie', async () => {
      const response = await login(verifiedEmail).expect(200);

      expect(response.body).toEqual({
        accessToken: expect.any(String) as string,
        tokenType: 'Bearer',
        expiresIn: 900,
        user: {
          id: expect.any(String) as string,
          firstName: 'E2E',
          lastName: null,
          email: verifiedEmail,
          role: 'CUSTOMER',
        },
      });
      expect(response.headers['cache-control']).toBe('no-store');

      const cookie = refreshSetCookie(response) ?? '';
      expect(cookie).toMatch(/; HttpOnly/i);
      expect(cookie).toMatch(/; Secure/i);
      expect(cookie).toMatch(/; SameSite=Strict/i);
      expect(cookie).toMatch(/; Path=\/api\/auth/);
      expect(cookie).not.toMatch(/; Domain=/i);
    });

    it('never puts secrets in the response body', async () => {
      const response = await login(verifiedEmail).expect(200);
      const body = JSON.stringify(response.body);

      expect(body).not.toContain(refreshTokenFrom(response));
      expect(body).not.toMatch(/password|hash|refresh/i);
    });

    it('issues an access token tied to the new session', async () => {
      const response = await login(verifiedEmail).expect(200);
      const body = response.body as {
        accessToken: string;
        user: { id: string };
      };
      const refreshToken = refreshTokenFrom(response);

      await expect(tokens.verifyAccessToken(body.accessToken)).resolves.toEqual(
        {
          sub: body.user.id,
          sid: refreshToken.split('.')[0],
          role: 'CUSTOMER',
        },
      );
    });

    it('stores only the hash of the refresh secret, with a 7-day expiry and device info', async () => {
      const before = Date.now();
      const response = await login(verifiedEmail).expect(200);
      const refreshToken = refreshTokenFrom(response);
      const secret = refreshToken.split('.')[1];

      const session = await sessionOf(refreshToken);
      expect(session.refreshTokenHash).toBe(hashSecureToken(secret));
      expect(session.refreshTokenHash).not.toContain(secret);
      expect(session.revokedAt).toBeNull();
      expect(session.deviceInfo).toBe('ceylora-e2e');
      expect(session.expiresAt.getTime()).toBeGreaterThanOrEqual(
        before + 7 * DAY_MS - 1000,
      );
      expect(session.expiresAt.getTime()).toBeLessThanOrEqual(
        Date.now() + 7 * DAY_MS + 1000,
      );
    });

    it('accepts the email in any case and with surrounding spaces', async () => {
      await login(`  ${verifiedEmail.toUpperCase()} `).expect(200);
    });

    it('gives a wrong password and an unknown email the same generic 401', async () => {
      const wrongPassword = await login(verifiedEmail, 'Wrong#Pass1').expect(
        401,
      );
      const unknownEmail = await login(uniqueEmail('nobody')).expect(401);

      expect(wrongPassword.body).toEqual({
        statusCode: 401,
        message: 'Invalid email or password',
        error: 'Unauthorized',
      });
      expect(unknownEmail.body).toEqual(wrongPassword.body);
      expect(refreshSetCookie(wrongPassword)).toBeUndefined();
    });

    it('answers an unverified customer exactly like an unknown email', async () => {
      const email = await createCustomer('unverified', { verify: false });

      const response = await login(email).expect(401);
      const unknown = await login(uniqueEmail('nobody')).expect(401);

      expect(response.body).toEqual(unknown.body);
      expect(refreshSetCookie(response)).toBeUndefined();
    });

    it('hides an unverified account from a wrong password', async () => {
      const email = await createCustomer('unverified-wrong', { verify: false });

      await login(email, 'Wrong#Pass1').expect(401);
    });

    it('rejects a disabled account with the generic 401', async () => {
      const email = await createCustomer('disabled');
      await prisma.user.update({ where: { email }, data: { isActive: false } });

      const response = await login(email).expect(401);

      expect((response.body as { message: string }).message).toBe(
        'Invalid email or password',
      );
    });

    it.each(ADMIN_ROLES)('rejects a %s with the generic 401', async (name) => {
      const email = uniqueEmail('admin');
      const role = await prisma.role.findUniqueOrThrow({
        where: { name },
      });
      await prisma.$transaction(async (tx) => {
        const user = await tx.user.create({
          data: { firstName: 'Admin', email, isEmailVerified: true },
        });
        await tx.authAccount.create({
          data: {
            userId: user.id,
            provider: 'EMAIL',
            providerAccountId: user.id,
            passwordHash: await hash(PASSWORD, { type: argon2id }),
          },
        });
        await tx.userRole.create({
          data: { userId: user.id, roleId: role.id },
        });
      });

      await login(email).expect(401);
    });

    it('rejects invalid input with 400 before any lookup', async () => {
      await http()
        .post('/api/auth/login')
        .send({ email: 'not-an-email', password: '' })
        .expect(400);
      await http()
        .post('/api/auth/login')
        .send({
          email: verifiedEmail,
          password: PASSWORD,
          role: 'SENIOR_SUPER_ADMIN',
        })
        .expect(400);
    });
  });

  describe('registration does not reveal accounts', () => {
    const ACCEPTED = {
      message:
        'Check your email to continue. If you already have an account, sign in or reset your password',
    };
    const OTHER_PASSWORD = 'Cardamom#2026';

    const register = (email: string) =>
      http()
        .post('/api/auth/register')
        .send({ firstName: 'Other', lastName: 'Person', email });

    /** Everything stored about an address, to show that nothing changed. */
    const stored = (email: string) =>
      prisma.user.findMany({
        where: { email },
        include: {
          accounts: true,
          roles: true,
          emailVerificationTokens: true,
          sessions: true,
        },
      });

    /** Runs registrations and waits for the work that follows the responses. */
    async function settled<T>(run: () => Promise<T>): Promise<T> {
      const service = app.get(AuthService) as unknown as {
        completeRegistration: () => Promise<void>;
      };
      const background = vi.spyOn(service, 'completeRegistration');
      try {
        const result = await run();
        await Promise.all(background.mock.results.map((r) => r.value));
        return result;
      } finally {
        background.mockRestore();
      }
    }

    const noticesTo = (email: string) =>
      sentNotices.filter((to) => to === email).length;

    it.each([
      ['verified', true],
      ['unverified', false],
    ])(
      'answers a %s existing address like a new one and changes nothing',
      async (_case, verify) => {
        const email = await createCustomer('taken', { verify });
        const before = await stored(email);
        const emailsBefore = sentEmails.length;

        const existing = await settled(() =>
          register(`  ${email.toUpperCase()} `),
        );
        const fresh = await settled(() => register(uniqueEmail('fresh')));

        expect([existing.status, fresh.status]).toEqual([202, 202]);
        expect(existing.body).toEqual(ACCEPTED);
        expect(fresh.body).toEqual(ACCEPTED);
        expect(existing.headers['content-type']).toBe(
          fresh.headers['content-type'],
        );
        expect(existing.headers['content-length']).toBe(
          fresh.headers['content-length'],
        );
        expect(setCookies(existing)).toEqual([]);
        expect(await stored(email)).toEqual(before);
        // Only the new address got a verification link.
        expect(sentEmails).toHaveLength(emailsBefore + 1);
        expect(noticesTo(email)).toBe(1);
      },
    );

    it('gives the same sign-in answer after registering a new or a taken address', async () => {
      const taken = await createCustomer('probe');
      const fresh = uniqueEmail('probe-fresh');
      await settled(async () => {
        await register(taken).expect(202);
        await register(fresh).expect(202);
      });

      const forTaken = await login(taken, OTHER_PASSWORD).expect(401);
      const forFresh = await login(fresh, OTHER_PASSWORD).expect(401);

      expect(forTaken.body).toEqual(forFresh.body);
      await login(taken).expect(200);
    });

    it('notifies an owner at most once a day', async () => {
      const email = await createCustomer('repeat');

      for (let i = 0; i < 3; i++) {
        await settled(() => register(email).expect(202));
      }

      expect(noticesTo(email)).toBe(1);
    });

    it('creates one account and sends one notice for simultaneous requests', async () => {
      const email = uniqueEmail('race');

      const responses = await settled(() =>
        Promise.all(Array.from({ length: 5 }, () => register(email))),
      );

      expect(responses.map((r) => r.status)).toEqual(Array(5).fill(202));
      for (const response of responses) {
        expect(response.body).toEqual(ACCEPTED);
      }
      const users = await stored(email);
      expect(users).toHaveLength(1);
      expect(users[0].accounts).toHaveLength(1);
      expect(users[0].roles).toHaveLength(1);
      expect(sentEmails.filter((m) => m.to === email)).toHaveLength(1);
      expect(noticesTo(email)).toBe(1);
    });
  });

  describe('the owner of the address chooses the password', () => {
    const ATTACKER_PASSWORD = 'Attacker#2026';
    const OWNER_PASSWORD = 'Cardamom#2026';
    const INVALID = 'Invalid or expired verification link';

    const storedHash = async (email: string) => {
      const user = await prisma.user.findUniqueOrThrow({
        where: { email },
        include: { accounts: true },
      });
      return user.accounts[0].passwordHash;
    };

    /**
     * An unverified account holding a password someone else chose, as the
     * earlier registration flow left them.
     */
    async function legacyPending(label: string) {
      const email = await createCustomer(label, { verify: false });
      const { id } = await prisma.user.findUniqueOrThrow({ where: { email } });
      await prisma.authAccount.updateMany({
        where: { userId: id },
        data: {
          passwordHash: await hash(ATTACKER_PASSWORD, { type: argon2id }),
        },
      });
      return { email, id, token: await linkFor(email) };
    }

    /** A live link for any account, which the API would not normally issue. */
    async function plantedToken(email: string) {
      const { id } = await prisma.user.findUniqueOrThrow({ where: { email } });
      const token = generateSecureToken();
      await prisma.emailVerificationToken.create({
        data: {
          userId: id,
          tokenHash: hashSecureToken(token),
          expiresAt: new Date(Date.now() + DAY_MS),
        },
      });
      return token;
    }

    it('refuses a password at registration', async () => {
      const email = uniqueEmail('chosen');

      await http()
        .post('/api/auth/register')
        .send({ firstName: 'E2E', email, password: ATTACKER_PASSWORD })
        .expect(400);
      expect(await prisma.user.count({ where: { email } })).toBe(0);
    });

    it('gives the victim, not the registrant, the account', async () => {
      // The attacker registers the victim's address; the victim gets the link.
      const email = await createCustomer('victim', { verify: false });
      await login(email, ATTACKER_PASSWORD).expect(401);

      await verifyEmail(await linkFor(email), OWNER_PASSWORD).expect(200);

      await login(email, ATTACKER_PASSWORD).expect(401);
      await login(email, OWNER_PASSWORD).expect(200);
      expect(await storedHash(email)).toMatch(/^\$argon2id\$/);
    });

    it('overwrites a password set before verification', async () => {
      const { email, token } = await legacyPending('legacy');
      await login(email, ATTACKER_PASSWORD).expect(401);

      await verifyEmail(token, OWNER_PASSWORD).expect(200);

      await login(email, ATTACKER_PASSWORD).expect(401);
      await login(email, OWNER_PASSWORD).expect(200);
    });

    it('keeps the link usable after a password that is too weak', async () => {
      const email = await createCustomer('weak', { verify: false });
      const token = await linkFor(email);

      await verifyEmail(token, 'weak').expect(400);
      await http().post('/api/auth/verify-email').send({ token }).expect(400);
      await verifyEmail(token).expect(200);
    });

    it('records the verification without the token or password', async () => {
      const email = await createCustomer('audited');
      const { id } = await prisma.user.findUniqueOrThrow({ where: { email } });

      const records = await prisma.auditLog.findMany({
        where: { targetId: id, action: 'CUSTOMER_EMAIL_VERIFIED' },
      });

      expect(records).toHaveLength(1);
      expect(records[0].metadata).toEqual({});
      expect(records[0].actorUserId).toBeNull();
    });

    it('refuses a replayed link', async () => {
      const email = await createCustomer('replay', { verify: false });
      const token = await linkFor(email);
      await verifyEmail(token, OWNER_PASSWORD).expect(200);
      const before = await storedHash(email);

      const replay = await verifyEmail(token, ATTACKER_PASSWORD).expect(400);

      expect((replay.body as { message: string }).message).toBe(INVALID);
      expect(await storedHash(email)).toBe(before);
    });

    it('refuses an expired link and leaves the account unusable', async () => {
      const { email, id, token } = await legacyPending('expired');
      await prisma.emailVerificationToken.updateMany({
        where: { userId: id },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      const before = await storedHash(email);

      await verifyEmail(token, OWNER_PASSWORD).expect(400);

      expect(await storedHash(email)).toBe(before);
      await login(email, OWNER_PASSWORD).expect(401);
    });

    it('lets only one of several simultaneous verifications choose the password', async () => {
      const email = await createCustomer('verify-race', { verify: false });
      const token = await linkFor(email);
      const passwords = [1, 2, 3, 4].map((n) => `Cardamom#202${n}`);

      const responses = await Promise.all(
        passwords.map((password) => verifyEmail(token, password)),
      );

      const statuses = responses.map((r) => r.status);
      expect(statuses.filter((s) => s === 200)).toHaveLength(1);
      expect(statuses.filter((s) => s === 400)).toHaveLength(3);
      for (const [i, password] of passwords.entries()) {
        await login(email, password).expect(statuses[i] === 200 ? 200 : 401);
      }
    });

    it.each([
      ['a verified customer', async () => createCustomer('owned')],
      [
        'a disabled account',
        async () => {
          const email = await createCustomer('frozen', { verify: false });
          await prisma.user.update({
            where: { email },
            data: { isActive: false },
          });
          return email;
        },
      ],
      [
        'an unverified admin',
        async () => {
          const email = await createCustomer('promoted', { verify: false });
          const role = await prisma.role.findUniqueOrThrow({
            where: { name: 'JUNIOR_SUPER_ADMIN' },
          });
          await prisma.userRole.updateMany({
            where: { user: { email } },
            data: { roleId: role.id },
          });
          return email;
        },
      ],
    ])('cannot change the password of %s', async (_case, arrange) => {
      const email = await arrange();
      const token = await plantedToken(email);
      const before = await storedHash(email);

      await verifyEmail(token, ATTACKER_PASSWORD).expect(400);

      expect(await storedHash(email)).toBe(before);
    });

    /** Requests another link and waits for the work after the response. */
    async function resend(email: string, times = 1) {
      const service = app.get(EmailVerificationService) as unknown as {
        sendNewLink: () => Promise<void>;
      };
      const background = vi.spyOn(service, 'sendNewLink');
      try {
        const responses = await Promise.all(
          Array.from({ length: times }, () =>
            http().post('/api/auth/resend-verification').send({ email }),
          ),
        );
        await Promise.all(background.mock.results.map((r) => r.value));
        return responses;
      } finally {
        background.mockRestore();
      }
    }

    /** As if every link so far had been issued two minutes earlier. */
    async function passCooldown(email: string) {
      const tokens = await prisma.emailVerificationToken.findMany({
        where: { user: { email } },
      });
      for (const { id, createdAt } of tokens) {
        await prisma.emailVerificationToken.update({
          where: { id },
          data: { createdAt: new Date(createdAt.getTime() - 2 * 60 * 1000) },
        });
      }
    }

    const linksTo = (email: string) =>
      sentEmails
        .filter((m) => m.to === email)
        .map((m) => tokenIn(m.verificationUrl));

    it('cannot be used to break the link the owner already has', async () => {
      const email = await createCustomer('flooded', { verify: false });
      const first = await linkFor(email);

      for (let i = 0; i < 8; i++) {
        await passCooldown(email);
        await resend(email);
      }

      expect(linksTo(email)).toHaveLength(5);
      await verifyEmail(first, OWNER_PASSWORD).expect(200);
      await login(email, OWNER_PASSWORD).expect(200);
    });

    it('gives a new working link, and using one spends all of them', async () => {
      const email = await createCustomer('resent', { verify: false });
      await linkFor(email);
      await passCooldown(email);

      await resend(email);
      const [first, second] = linksTo(email);

      expect(second).not.toBe(first);
      await verifyEmail(second, OWNER_PASSWORD).expect(200);
      await verifyEmail(first, ATTACKER_PASSWORD).expect(400);
    });

    it('sends one email for simultaneous resends', async () => {
      const email = await createCustomer('resend-race', { verify: false });
      await linkFor(email);
      await passCooldown(email);

      const responses = await resend(email, 6);

      expect(responses.map((r) => r.status)).toEqual(Array(6).fill(202));
      expect(linksTo(email)).toHaveLength(2);
    });

    it('lets only one of two different live links set the password', async () => {
      const email = await createCustomer('two-links', { verify: false });
      await linkFor(email);
      await passCooldown(email);
      await resend(email);

      const passwords = ['Cardamom#2027', 'Cardamom#2028'];
      const responses = await Promise.all(
        linksTo(email).map((token, i) => verifyEmail(token, passwords[i])),
      );

      expect(responses.map((r) => r.status).sort((a, b) => a - b)).toEqual([
        200, 400,
      ]);
    });

    it('answers a limited account like an unknown address', async () => {
      const email = await createCustomer('limited', { verify: false });
      await linkFor(email);

      const [limited] = await resend(email); // within the cooldown
      const [unknown] = await resend(uniqueEmail('nobody'));

      expect([limited.status, unknown.status]).toEqual([202, 202]);
      expect(limited.body).toEqual(unknown.body);
    });

    it('never puts the registered name into an email', async () => {
      const email = uniqueEmail('named');
      const name = '<a href="https://evil.example">Claim your prize</a>';
      await http()
        .post('/api/auth/register')
        .send({ firstName: name, lastName: 'Evil', email })
        .expect(202);
      await linkFor(email);
      await http()
        .post('/api/auth/forgot-password')
        .send({ email })
        .expect(202);

      const reset = await vi.waitFor(() => {
        const message = sentResets.find((m) => m.to === email);
        if (!message) throw new Error('No reset email');
        return message;
      });
      const verification = sentEmails.find((m) => m.to === email);
      expect(JSON.stringify([verification, reset])).not.toMatch(/evil|prize/i);
    });

    it('lets the owner take over a pending account by password reset', async () => {
      const { email, token } = await legacyPending('reset-pending');

      await http()
        .post('/api/auth/forgot-password')
        .send({ email })
        .expect(202);
      const reset = await vi.waitFor(() => {
        const message = sentResets.filter((m) => m.to === email).at(-1);
        if (!message) throw new Error('No reset email');
        return tokenIn(message.resetUrl);
      });
      await http()
        .post('/api/auth/reset-password')
        .send({ token: reset, password: OWNER_PASSWORD })
        .expect(200);

      // The verification link died with the reset.
      await verifyEmail(token, ATTACKER_PASSWORD).expect(400);
      await login(email, ATTACKER_PASSWORD).expect(401);
      await login(email, OWNER_PASSWORD).expect(200);
    });
  });

  describe('POST /api/auth/refresh', () => {
    let email: string;

    beforeAll(async () => {
      email = await createCustomer('refresh');
    });

    it('rotates the refresh token and issues a new access token', async () => {
      const loginResponse = await login(email).expect(200);
      const original = refreshTokenFrom(loginResponse);
      const expiresBefore = (await sessionOf(original)).expiresAt;

      const response = await refresh(original).expect(200);
      const rotated = refreshTokenFrom(response);
      const body = response.body as { accessToken: string };

      expect(response.body).toEqual({
        accessToken: expect.any(String) as string,
        tokenType: 'Bearer',
        expiresIn: 900,
      });
      expect(response.headers['cache-control']).toBe('no-store');
      expect(rotated).not.toBe(original);
      // Same session, new secret; the session's lifetime is not extended.
      expect(rotated.split('.')[0]).toBe(original.split('.')[0]);
      const session = await sessionOf(rotated);
      expect(session.refreshTokenHash).toBe(
        hashSecureToken(rotated.split('.')[1]),
      );
      expect(session.expiresAt).toEqual(expiresBefore);
      expect(refreshSetCookie(response)).toContain(
        `Expires=${expiresBefore.toUTCString()}`,
      );
      await expect(
        tokens.verifyAccessToken(body.accessToken),
      ).resolves.toMatchObject({
        sid: original.split('.')[0],
      });
    });

    it('detects replay of a rotated token and revokes the whole session', async () => {
      const original = refreshTokenFrom(await login(email).expect(200));
      const rotated = refreshTokenFrom(await refresh(original).expect(200));

      // The attacker (or a stale client) presents the old token.
      const replay = await refresh(original).expect(401);
      expect(replay.body).toEqual({
        statusCode: 401,
        message: 'Invalid or expired session',
        error: 'Unauthorized',
      });
      expect(refreshSetCookie(replay)).toMatch(/Expires=Thu, 01 Jan 1970/);
      expect((await sessionOf(original)).revokedAt).not.toBeNull();

      // The legitimate holder's newer token is now dead too.
      await refresh(rotated).expect(401);
    });

    it('allows only one of two simultaneous refreshes with the same token', async () => {
      const original = refreshTokenFrom(await login(email).expect(200));

      const results = await Promise.all([refresh(original), refresh(original)]);

      expect(results.map((r) => r.status).sort((a, b) => a - b)).toEqual([
        200, 401,
      ]);
      // Strict rotation: the loser looks like a replay, so the session ends.
      expect((await sessionOf(original)).revokedAt).not.toBeNull();
    });

    it('rejects an expired session', async () => {
      const token = refreshTokenFrom(await login(email).expect(200));
      await prisma.session.update({
        where: { id: token.split('.')[0] },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });

      await refresh(token).expect(401);
    });

    it('revokes the session if the account was disabled after login', async () => {
      const disabledEmail = await createCustomer('refresh-disabled');
      const token = refreshTokenFrom(await login(disabledEmail).expect(200));
      await prisma.user.update({
        where: { email: disabledEmail },
        data: { isActive: false },
      });

      await refresh(token).expect(401);
      expect((await sessionOf(token)).revokedAt).not.toBeNull();
    });

    it.each([
      ['no cookie', undefined],
      ['a malformed cookie', 'garbage'],
      [
        'an unknown session',
        `00000000-0000-4000-8000-000000000000.${'a'.repeat(43)}`,
      ],
    ])('rejects %s with 401', async (_case, token) => {
      await refresh(token).expect(401);
    });
  });

  describe('POST /api/auth/logout', () => {
    it('revokes the session, clears the cookie and makes the token useless', async () => {
      const email = await createCustomer('logout');
      const token = refreshTokenFrom(await login(email).expect(200));

      const response = await http()
        .post('/api/auth/logout')
        .set('Cookie', cookieHeader(token))
        .expect(204);

      expect(refreshSetCookie(response)).toMatch(/Expires=Thu, 01 Jan 1970/);
      expect((await sessionOf(token)).revokedAt).not.toBeNull();
      await refresh(token).expect(401);
    });

    it('is safe to repeat and works without a cookie', async () => {
      const email = await createCustomer('logout-twice');
      const token = refreshTokenFrom(await login(email).expect(200));

      await http()
        .post('/api/auth/logout')
        .set('Cookie', cookieHeader(token))
        .expect(204);
      await http()
        .post('/api/auth/logout')
        .set('Cookie', cookieHeader(token))
        .expect(204);
      await http().post('/api/auth/logout').expect(204);
    });

    it('only ends the session it belongs to', async () => {
      const email = await createCustomer('two-devices');
      const phone = refreshTokenFrom(await login(email).expect(200));
      const laptop = refreshTokenFrom(await login(email).expect(200));

      await http()
        .post('/api/auth/logout')
        .set('Cookie', cookieHeader(phone))
        .expect(204);

      await refresh(laptop).expect(200);
    });
  });

  describe('CORS with credentials', () => {
    it('lets the allowlisted frontend send cookies', async () => {
      const response = await http()
        .options('/api/auth/refresh')
        .set('Origin', ALLOWED_ORIGIN)
        .set('Access-Control-Request-Method', 'POST')
        .expect(204);

      expect(response.headers['access-control-allow-origin']).toBe(
        ALLOWED_ORIGIN,
      );
      expect(response.headers['access-control-allow-credentials']).toBe('true');
    });

    it('grants nothing to other origins', async () => {
      const response = await http()
        .options('/api/auth/refresh')
        .set('Origin', 'http://evil.example')
        .set('Access-Control-Request-Method', 'POST');

      expect(response.headers['access-control-allow-origin']).toBeUndefined();
    });
  });

  describe('rate limiting', () => {
    let throttledApp: INestApplication<App>;

    beforeAll(async () => {
      throttledApp = await createApp({ throttle: true });
    });

    afterAll(async () => {
      await throttledApp.close();
    });

    it('allows 5 login attempts per minute per IP, then answers 429', async () => {
      const attempt = () =>
        request(throttledApp.getHttpServer())
          .post('/api/auth/login')
          .send({ email: uniqueEmail('throttle'), password: 'Wrong#Pass1' });

      for (let i = 0; i < 5; i++) {
        await attempt().expect(401);
      }
      const blocked = await attempt().expect(429);
      expect(blocked.headers['retry-after']).toBeDefined();
    });

    it('limits resend-verification to 3 requests per minute per IP', async () => {
      const attempt = () =>
        request(throttledApp.getHttpServer())
          .post('/api/auth/resend-verification')
          .send({ email: uniqueEmail('resend') });

      for (let i = 0; i < 3; i++) {
        await attempt().expect(202);
      }
      await attempt().expect(429);
    });
  });
});
