import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash } from 'argon2';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { REFRESH_COOKIE_NAME } from './../src/auth/refresh-cookie.js';
import { hashSecureToken } from './../src/auth/secure-token.js';
import { TokenService } from './../src/auth/token.service.js';
import { type EmailVerificationMessage, Mailer } from './../src/mail/mailer.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';
const ALLOWED_ORIGIN = 'http://localhost:5173';
const DAY_MS = 24 * 60 * 60 * 1000;
const ADMIN_ROLES = ['SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN'] as const;

/** Captures verification emails instead of sending them. */
const sentEmails: EmailVerificationMessage[] = [];
const capturingMailer: Mailer = {
  delivers: true,
  sendAdminInvitation: () => Promise.resolve(),
  sendPasswordReset: () => Promise.resolve(),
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

  /** Registers a customer and, unless told otherwise, verifies the email. */
  async function createCustomer(
    label: string,
    { verify = true } = {},
  ): Promise<string> {
    const email = uniqueEmail(label);
    await http()
      .post('/api/auth/register')
      .send({ firstName: 'E2E', email, password: PASSWORD })
      .expect(201);

    if (verify) {
      const message = sentEmails.filter((m) => m.to === email).at(-1);
      if (!message) throw new Error(`No verification email for ${email}`);
      const token = new URL(message.verificationUrl).hash.slice(
        '#token='.length,
      );
      await http().post('/api/auth/verify-email').send({ token }).expect(200);
    }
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

    it('rejects an unverified customer with 403 EMAIL_NOT_VERIFIED', async () => {
      const email = await createCustomer('unverified', { verify: false });

      const response = await login(email).expect(403);

      expect(response.body).toEqual({
        statusCode: 403,
        error: 'Forbidden',
        code: 'EMAIL_NOT_VERIFIED',
        message: 'Email address has not been verified',
      });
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
