import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { hashPassword } from './../src/auth/password.js';
import { SessionService } from './../src/auth/session.service.js';
import { TokenService } from './../src/auth/token.service.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

/** Abuse from outside: floods, forged requests and hostile input. */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'security-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';

describe('Security hardening (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let counter = 0;

  const newEmail = () => `${Date.now()}.${++counter}@${DOMAIN}`;
  const post = (path: string) =>
    request(app.getHttpServer()).post(`/api/auth/${path}`);
  const registration = (override: object = {}) => ({
    firstName: 'Test',
    email: newEmail(),
    password: PASSWORD,
    ...override,
  });
  const createUser = async (role: RoleName) => {
    const email = newEmail();
    const passwordHash = await hashPassword(PASSWORD);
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
  };
  const cleanUp = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  // A new app per test, so each starts with fresh rate limits.
  beforeEach(async () => {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();
    app = moduleRef.createNestApplication<INestApplication<App>>({
      logger: false,
    });
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    await cleanUp();
  });
  afterEach(async () => {
    await cleanUp();
    await app.close();
  });

  it.each([
    ['register', {}],
    ['verify-email', { token: 'A'.repeat(43) }],
  ])('limits requests to /auth/%s', async (path, body) => {
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) {
      statuses.push((await post(path).send(body)).status);
    }

    expect(statuses.at(0)).toBe(400);
    expect(statuses.at(-1)).toBe(429);
  });

  it('ignores a forged X-Forwarded-For when limiting', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const response = await post('login')
        .set('X-Forwarded-For', `203.0.113.${i}`)
        .send({ email: newEmail(), password: 'wrong' });
      statuses.push(response.status);
    }

    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  // An HTML form can send these types from any website, without a preflight.
  it.each(['application/x-www-form-urlencoded', 'text/plain'])(
    'refuses a login sent as %s',
    async (type) => {
      const { email } = await createUser('CUSTOMER');

      const response = await post('login')
        .set('Content-Type', type)
        .set('Origin', 'https://attacker.example')
        .send(new URLSearchParams({ email, password: PASSWORD }).toString());

      expect(response.headers['set-cookie']).toBeUndefined();
      expect(response.status).toBe(415);
    },
  );

  it('still accepts JSON, and requests without a body', async () => {
    const { email } = await createUser('CUSTOMER');

    await post('login')
      .set('Content-Type', 'application/json; charset=utf-8')
      .send(JSON.stringify({ email, password: PASSWORD }))
      .expect(200);
    await post('logout').expect(204);
    await post('logout').set('Content-Length', '0').expect(204);
  });

  it.each([
    { firstName: 'A\u0000B' },
    { lastName: 'A\u0000B' },
    { phoneNumber: '1\u00002' },
    { firstName: 'A\r\nBcc: x' },
  ])('refuses control characters: %j', async (override) => {
    await post('register').send(registration(override)).expect(400);
  });

  it.each([
    'from=0000-01-01T00:00:00Z',
    'to=9999-12-31T23:59:59-23:00',
    `cursor=${Buffer.from('999999999999999.00000000-0000-4000-8000-000000000000').toString('base64url')}`,
  ])('refuses a time out of range: %s', async (query) => {
    const { id } = await createUser('SENIOR_SUPER_ADMIN');
    const { sessionId } = await app.get(SessionService).create(id, {});
    const { accessToken } = await app.get(TokenService).signAccessToken({
      sub: id,
      sid: sessionId,
      role: 'SENIOR_SUPER_ADMIN',
      mfa: true,
    });

    await request(app.getHttpServer())
      .get(`/api/admin/audit-logs?${query}`)
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(400);
  });

  it('answers bad requests without internal details', async () => {
    const malformed = await post('login')
      .set('Content-Type', 'application/json')
      .send('{"password":"hunter2",');
    const large = await post('login').send({ email: 'x'.repeat(200_000) });

    expect(malformed.status).toBe(400);
    expect(large.status).toBe(413);
    for (const { text, headers } of [malformed, large]) {
      expect(text).not.toMatch(/hunter2|node_modules|\.[jt]s:\d+/);
      expect(headers).not.toHaveProperty('x-powered-by');
      expect(headers).toHaveProperty('strict-transport-security');
      expect(headers).toHaveProperty('x-content-type-options', 'nosniff');
    }
  });

  it('gives other websites no CORS access', async () => {
    const response = await request(app.getHttpServer())
      .options('/api/auth/login')
      .set('Origin', 'https://attacker.example')
      .set('Access-Control-Request-Method', 'POST');

    expect(response.headers).not.toHaveProperty('access-control-allow-origin');
  });
});
