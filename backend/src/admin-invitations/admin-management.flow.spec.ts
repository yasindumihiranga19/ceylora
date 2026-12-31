import { Global, type INestApplication, Logger, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash, verify as verifyHash } from 'argon2';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import { AdminAccountsModule } from '../admin-accounts/admin-accounts.module.js';
import { AdminAuthModule } from '../admin-auth/admin-auth.module.js';
import { totpCode, totpStepAt } from '../admin-auth/totp.js';
import { configureApp } from '../app.setup.js';
import { AuditLogsModule } from '../audit-logs/audit-logs.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { hashSecureToken } from '../auth/secure-token.js';
import { TokenService } from '../auth/token.service.js';
import { AuthorizationModule } from '../authorization/authorization.module.js';
import { type AdminInvitationMessage, Mailer } from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AdminInvitationsModule } from './admin-invitations.module.js';
import { INVITATION_TTL_MS } from './invitation.service.js';

/*
 * Invitations and admin accounts over real HTTP, guards, crypto and JWTs, on
 * an in-memory stand-in for the database that runs transactions one at a
 * time. Real row-lock races are in test/admin-management.e2e-spec.ts.
 */

const PASSWORD = 'Cinnamon#2026';
const START = new Date('2026-12-30T10:00:00.000Z');
const STEP_MS = 30_000;
const INVITEE = 'nimal@ceylora.example';
const env = {
  NODE_ENV: 'test',
  EMAIL_VERIFICATION_URL: 'http://localhost:5173/verify-email',
  ADMIN_INVITATION_URL: 'https://admin.ceylora.example/accept?lang=en',
  JWT_ACCESS_SECRET: 'unit-test-secret-that-is-at-least-32-chars',
  JWT_ACCESS_TTL_SECONDS: 900,
  REFRESH_TOKEN_TTL_DAYS: 7,
  MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
  CORS_ORIGINS: [],
  TRUST_PROXY: [],
};

vi.mock('argon2', async (original) => ({
  ...(await original<typeof import('argon2')>()),
  needsRehash: () => false,
}));

class FakeMailer extends Mailer {
  delivers = true;
  sendRegistrationNotice = () => Promise.resolve();
  sendAdminSignInLink = () => Promise.resolve();
  error?: Error;
  invitations: AdminInvitationMessage[] = [];
  sendEmailVerification = () => Promise.resolve();
  sendPasswordReset = () => Promise.resolve();
  sendPasswordChanged = () => Promise.resolve();
  sendAdminInvitation = (message: AdminInvitationMessage) => {
    if (this.error) return Promise.reject(this.error);
    this.invitations.push(message);
    return Promise.resolve();
  };
  lastToken = () =>
    new URL(this.invitations.at(-1)!.acceptanceUrl).hash.replace('#token=', '');
}

const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

describe('Admin invitations and accounts', () => {
  let app: INestApplication<App>;
  let prisma: InMemoryPrisma;
  let mailer: FakeMailer;
  let passwordHash: string;
  let logged: string[];
  let senior: Row;
  let seniorToken: string;

  async function createApp(throttle = false) {
    prisma = new InMemoryPrisma();
    mailer = new FakeMailer();
    @Global()
    @Module({
      providers: [{ provide: PrismaService, useValue: prisma }],
      exports: [PrismaService],
    })
    class InMemoryPrismaModule {}

    let builder = Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
          load: [() => env],
        }),
        InMemoryPrismaModule,
        AuthModule,
        AdminAuthModule,
        AdminInvitationsModule,
        AdminAccountsModule,
        AuditLogsModule,
        AuthorizationModule,
      ],
    })
      .overrideProvider(Mailer)
      .useValue(mailer);
    if (!throttle) {
      builder = builder
        .overrideGuard(ThrottlerGuard)
        .useValue({ canActivate: () => true });
    }
    app = (await builder.compile()).createNestApplication();
    configureApp(app);
    await app.init();

    for (const name of [
      'SENIOR_SUPER_ADMIN',
      'JUNIOR_SUPER_ADMIN',
      'CUSTOMER',
    ]) {
      prisma.insert('role', { name });
    }
    senior = addUser('SENIOR_SUPER_ADMIN');
    seniorToken = await sessionFor(senior);
  }

  beforeAll(async () => {
    passwordHash = await hash(PASSWORD, {
      type: argon2id,
      memoryCost: 1024,
      timeCost: 2,
    });
  });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(START);
    logged = [];
    for (const level of ['log', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args) => {
        logged.push(args.map(String).join(' '));
      });
    }
    await createApp();
  });

  afterEach(async () => {
    await app.close();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const advance = (ms: number) => vi.setSystemTime(Date.now() + ms);

  /** Moves time on, past the senior's 15-minute access token, and renews it. */
  const later = async (ms: number) => {
    advance(ms);
    seniorToken = await sessionFor(senior);
  };

  function addUser(role: string, overrides: Row = {}): Row {
    const userId = randomUUID();
    const user = prisma.insert('user', {
      id: userId,
      firstName: 'Asha',
      email: `${userId}@ceylora.example`,
      isEmailVerified: true,
      ...overrides,
    });
    const roleId = prisma.rows.role.find((r) => r.name === role)!.id as string;
    prisma.insert('userRole', { userId, roleId });
    prisma.insert('authAccount', { userId, provider: 'EMAIL', passwordHash });
    return user;
  }

  /** An access token for a live session, with MFA unless it is a customer. */
  async function sessionFor(user: Row, mfa = true): Promise<string> {
    const session = prisma.insert('session', {
      userId: user.id,
      refreshTokenHash: randomUUID(),
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });
    const { accessToken } = await app.get(TokenService).signAccessToken({
      sub: user.id as string,
      sid: session.id as string,
      role: 'CUSTOMER',
      ...(mfa && { mfa: true }),
    });
    return accessToken;
  }

  const call = (
    method: 'get' | 'post',
    path: string,
    token?: string,
    body?: object,
  ) => {
    const req = request(app.getHttpServer())[method](`/api/${path}`);
    if (token) void req.set('Authorization', `Bearer ${token}`);
    return body ? req.send(body) : req;
  };
  const invite = (email = INVITEE) =>
    call('post', 'admin/invitations', seniorToken, { email });
  const invitationAction = (id: string, action: string) =>
    call('post', `admin/invitations/${id}/${action}`, seniorToken);
  const step = (name: 'validate' | 'accept' | 'activate', body: object) =>
    call('post', `auth/admin/invitations/${name}`, undefined, body);
  const accountAction = (id: unknown, action: string, token = seniorToken) =>
    call('post', `admin/accounts/${String(id)}/${action}`, token);

  const expectCode = (
    response: request.Response,
    status: number,
    code: string,
  ) =>
    expect([response.status, (response.body as Row).code]).toEqual([
      status,
      code,
    ]);
  const cookieOf = (response: request.Response): string | undefined =>
    (response.headers['set-cookie'] as unknown as string[] | undefined)?.[0];
  const invitations = () => prisma.rows.adminInvitation;
  const enrollments = () => prisma.rows.adminInvitationEnrollment;
  const invitee = () => prisma.rows.user.find((u) => u.email === INVITEE);

  /** Invites INVITEE and returns the invitation id and emailed token. */
  async function invited() {
    const response = await invite().expect(201);
    const { invitation } = response.body as { invitation: Row };
    return { id: invitation.id as string, token: mailer.lastToken(), response };
  }
  const accept = (token: string, overrides: object = {}) =>
    step('accept', {
      token,
      firstName: 'Nimal',
      password: PASSWORD,
      ...overrides,
    });
  const secretOf = (response: request.Response) =>
    decodeBase32((response.body as { manualEntryKey: string }).manualEntryKey);
  const codeNow = (secret: Buffer, offset = 0) =>
    totpCode(secret, totpStepAt(new Date()) + offset);

  /** The whole invitee flow. */
  async function joined() {
    const { id, token } = await invited();
    const secret = secretOf(await accept(token).expect(200));
    const activation = await step('activate', {
      token,
      code: codeNow(secret),
    }).expect(200);
    const { accessToken } = activation.body as { accessToken: string };
    return { id, token, secret, activation, accessToken, user: invitee()! };
  }

  describe('creating invitations', () => {
    it('stores a hash, emails the token and returns neither', async () => {
      const { response, token } = await invited();

      expect(response.body).toEqual({
        emailDelivery: 'SENT',
        invitation: {
          id: expect.any(String) as string,
          email: INVITEE,
          status: 'PENDING',
          expiresAt: new Date(
            START.getTime() + INVITATION_TTL_MS,
          ).toISOString(),
          emailSentAt: START.toISOString(),
          acceptedAt: null,
          revokedAt: null,
          createdAt: START.toISOString(),
          updatedAt: expect.any(String) as string,
          invitedBy: {
            id: senior.id as string,
            firstName: 'Asha',
            lastName: null,
            email: senior.email as string,
          },
        },
      });
      expect(response.headers['cache-control']).toBe('no-store');
      expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(invitations()[0].tokenHash).toBe(hashSecureToken(token));
      expect(
        JSON.stringify([prisma.rows, response.body, logged]),
      ).not.toContain(token);
      expect(mailer.invitations[0]).toEqual({
        to: INVITEE,
        acceptanceUrl: `${env.ADMIN_INVITATION_URL}#token=${token}`,
        expiresAt: new Date(START.getTime() + INVITATION_TTL_MS),
      });
      expect(invitee()).toBeUndefined();
    });

    it('allows one pending invitation per email, however it is typed', async () => {
      await invite().expect(201);

      expectCode(
        await invite('  NIMAL@Ceylora.example '),
        409,
        'INVITATION_ALREADY_PENDING',
      );
      expect(invitations()).toHaveLength(1);
      expect(mailer.invitations).toHaveLength(1);
    });

    it('lets one of several simultaneous requests win', async () => {
      const responses = await Promise.all([invite(), invite(), invite()]);

      expect(responses.map((r) => r.status).toSorted((a, b) => a - b)).toEqual([
        201, 409, 409,
      ]);
      expect(invitations()).toHaveLength(1);
    });

    it.each(['CUSTOMER', 'JUNIOR_SUPER_ADMIN', 'SENIOR_SUPER_ADMIN'])(
      'never invites an existing %s',
      async (role) => {
        addUser(role, { email: INVITEE });

        expectCode(await invite(), 409, 'EMAIL_ALREADY_REGISTERED');
        expect(invitations()).toHaveLength(0);
      },
    );

    it.each([
      { email: INVITEE, role: 'SENIOR_SUPER_ADMIN' },
      { email: 'not-an-email' },
      {},
    ])('rejects invalid input %j', async (body) => {
      await call('post', 'admin/invitations', seniorToken, body).expect(400);
      expect(invitations()).toHaveLength(0);
    });

    it('reports a failed email, logs no secret, and can be resent', async () => {
      mailer.error = new Error('smtp said no to #token=whatever');
      const response = await invite().expect(201);

      expect(response.body).toMatchObject({
        emailDelivery: 'FAILED',
        invitation: { status: 'PENDING', emailSentAt: null },
      });
      expect(logged.join('\n')).toContain('Failed to send admin invitation');
      expect(logged.join('\n')).not.toContain('#token=');

      mailer.error = undefined;
      const { id } = (response.body as { invitation: { id: string } })
        .invitation;
      const resent = await invitationAction(id, 'resend').expect(200);
      expect(resent.body).toMatchObject({ emailDelivery: 'SENT' });
      await step('validate', { token: mailer.lastToken() }).expect(200);
    });

    it('does not claim delivery without a real provider', async () => {
      mailer.delivers = false;

      const { body } = await invite().expect(201);

      expect(body).toMatchObject({
        emailDelivery: 'SIMULATED',
        invitation: { emailSentAt: null },
      });
    });
  });

  describe('managing invitations', () => {
    it('lists by real status, newest first, in pages', async () => {
      const first = await invited();
      await invitationAction(first.id, 'revoke').expect(200);
      advance(1000);
      await invite('expired@ceylora.example').expect(201);
      await later(INVITATION_TTL_MS);
      await invite('pending@ceylora.example').expect(201);

      const list = async (query: string) => {
        const { body } = await call(
          'get',
          `admin/invitations?${query}`,
          seniorToken,
        ).expect(200);
        const { items, total } = body as { items: Row[]; total: number };
        return [total, ...items.map((i) => `${i.email}:${i.status}`)];
      };
      const [pending, expired, revoked] = [
        'pending@ceylora.example:PENDING',
        'expired@ceylora.example:EXPIRED',
        `${INVITEE}:REVOKED`,
      ];
      expect(await list('')).toEqual([3, pending, expired, revoked]);
      expect(await list('status=PENDING')).toEqual([1, pending]);
      expect(await list('status=EXPIRED')).toEqual([1, expired]);
      expect(await list('status=REVOKED')).toEqual([1, revoked]);
      expect(await list('page=2&pageSize=2')).toEqual([3, revoked]);
      await call('get', 'admin/invitations?pageSize=1000', seniorToken).expect(
        400,
      );
    });

    it('shows one invitation without its hash or submitted details', async () => {
      const { id, token } = await invited();
      await accept(token).expect(200);

      const { body } = await call(
        'get',
        `admin/invitations/${id}`,
        seniorToken,
      ).expect(200);

      expect(body).toMatchObject({ id, status: 'PENDING' });
      expect(JSON.stringify(body)).not.toMatch(/hash|secret|argon2/i);
      expectCode(
        await call('get', `admin/invitations/${randomUUID()}`, seniorToken),
        404,
        'INVITATION_NOT_FOUND',
      );
      await call('get', 'admin/invitations/1', seniorToken).expect(400);
    });

    it('resends with a new token and 24 hours, killing the old one', async () => {
      const { id, token: oldToken } = await invited();
      const oldSecret = secretOf(await accept(oldToken).expect(200));
      await later(60 * 60 * 1000);

      const { body } = await invitationAction(id, 'resend').expect(200);
      const newToken = mailer.lastToken();

      expect(newToken).not.toBe(oldToken);
      expect(body).toMatchObject({
        invitation: {
          id,
          expiresAt: new Date(Date.now() + INVITATION_TTL_MS).toISOString(),
        },
      });
      expect(enrollments()).toHaveLength(0);
      for (const response of [
        await step('validate', { token: oldToken }),
        await accept(oldToken),
        await step('activate', { token: oldToken, code: codeNow(oldSecret) }),
      ]) {
        expectCode(response, 400, 'INVALID_INVITATION');
      }
      // Nothing submitted through the old link carries over.
      expectCode(
        await step('activate', { token: newToken, code: codeNow(oldSecret) }),
        409,
        'INVITATION_NOT_STARTED',
      );
      await step('validate', { token: newToken }).expect(200);
    });

    it('revokes at once and for good, then allows a new invitation', async () => {
      const { id, token } = await invited();
      const secret = secretOf(await accept(token).expect(200));

      const { body } = await invitationAction(id, 'revoke').expect(200);

      expect(body).toMatchObject({
        status: 'REVOKED',
        revokedAt: START.toISOString(),
      });
      expect(enrollments()).toHaveLength(0);
      expectCode(
        await step('activate', { token, code: codeNow(secret) }),
        400,
        'INVALID_INVITATION',
      );
      for (const action of ['resend', 'revoke']) {
        expectCode(
          await invitationAction(id, action),
          409,
          'INVITATION_NOT_PENDING',
        );
      }
      await invite().expect(201);
    });

    it('treats an accepted invitation as final', async () => {
      const { id } = await joined();

      for (const action of ['resend', 'revoke']) {
        expectCode(
          await invitationAction(id, action),
          409,
          'INVITATION_NOT_PENDING',
        );
      }
      expect(invitations()[0].status).toBe('ACCEPTED');
    });

    it('rejects an expired invitation everywhere, then frees the email', async () => {
      const { id, token } = await invited();
      const secret = secretOf(await accept(token).expect(200));
      advance(INVITATION_TTL_MS - 1);
      await step('validate', { token }).expect(200);
      await later(1);

      for (const action of ['resend', 'revoke']) {
        expectCode(
          await invitationAction(id, action),
          409,
          'INVITATION_EXPIRED',
        );
      }
      for (const response of [
        await step('validate', { token }),
        await accept(token),
        await step('activate', { token, code: codeNow(secret) }),
      ]) {
        expectCode(response, 400, 'INVALID_INVITATION');
      }
      expect(invitations()[0].status).toBe('EXPIRED');
      expect(enrollments()).toHaveLength(0);
      expect(invitee()).toBeUndefined();
      await invite().expect(201);
    });

    it.each(['validate', 'accept', 'activate'] as const)(
      'rejects an overdue link at the %s step, whoever notices first',
      async (name) => {
        const { token } = await invited();
        const secret = secretOf(await accept(token).expect(200));
        await later(INVITATION_TTL_MS);
        const body = {
          validate: { token },
          accept: { token, firstName: 'Nimal', password: PASSWORD },
          activate: { token, code: codeNow(secret) },
        }[name];

        expectCode(await step(name, body), 400, 'INVALID_INVITATION');
        expect(invitations()[0].status).toBe('EXPIRED');
        expect(enrollments()).toHaveLength(0);
        expect(invitee()).toBeUndefined();
      },
    );

    it('replaces an overdue invitation that nobody touched', async () => {
      await invite().expect(201);
      await later(INVITATION_TTL_MS);

      await invite().expect(201);

      expect(invitations().map((i) => i.status)).toEqual([
        'EXPIRED',
        'PENDING',
      ]);
    });

    it('lets one of two simultaneous resends win, with a live link', async () => {
      const { id } = await invited();

      const responses = await Promise.all([
        invitationAction(id, 'resend'),
        invitationAction(id, 'resend'),
      ]);

      // Both read the same token hash only if they overlapped.
      const sent = responses.filter((r) => r.status === 200);
      expect(sent.length).toBeGreaterThan(0);
      expect(mailer.invitations).toHaveLength(1 + sent.length);
      await step('validate', { token: mailer.lastToken() }).expect(200);
    });
  });

  describe('accepting an invitation', () => {
    it('previews only the email and expiry', async () => {
      const { token } = await invited();

      const { body } = await step('validate', { token }).expect(200);

      expect(body).toEqual({
        email: INVITEE,
        expiresAt: new Date(START.getTime() + INVITATION_TTL_MS).toISOString(),
      });
    });

    it('rejects unknown and malformed tokens', async () => {
      await invited();

      expectCode(
        await step('validate', { token: 'A'.repeat(43) }),
        400,
        'INVALID_INVITATION',
      );
      await step('validate', { token: 'short' }).expect(400);
    });

    it('creates no account and no session at the password step', async () => {
      const { token } = await invited();
      const response = await accept(token).expect(200);

      expect(Object.keys(response.body as object).sort()).toEqual([
        'manualEntryKey',
        'otpauthUri',
        'qrCodeDataUrl',
      ]);
      expect((response.body as Row).otpauthUri).toContain(
        encodeURIComponent(INVITEE),
      );
      expect(cookieOf(response)).toBeUndefined();
      expect(invitee()).toBeUndefined();
      expect(prisma.rows.adminMfa).toHaveLength(0);

      const [stored] = enrollments();
      expect(stored.passwordHash).toMatch(/^\$argon2id\$/);
      expect(await verifyHash(stored.passwordHash, PASSWORD)).toBe(true);
      expect(stored.secretEncrypted).toMatch(/^v1\./);
      // Neither login works yet.
      for (const path of ['auth/login', 'auth/admin/login']) {
        await call('post', path, undefined, {
          email: INVITEE,
          password: PASSWORD,
        }).expect(401);
      }
    });

    it.each([
      { role: 'SENIOR_SUPER_ADMIN' },
      { email: 'someone.else@ceylora.example' },
      { isActive: true },
      { password: 'weak' },
      { firstName: ' ' },
    ])('rejects client-supplied %j', async (extra) => {
      const { token } = await invited();

      await accept(token, extra).expect(400);
      expect(enrollments()).toHaveLength(0);
    });

    it('leaves everything pending after a wrong code', async () => {
      const { token } = await invited();
      const secret = secretOf(await accept(token).expect(200));

      const response = await step('activate', {
        token,
        code: codeNow(secret, 50),
      });

      expectCode(response, 401, 'INVALID_MFA_CODE');
      expect(cookieOf(response)).toBeUndefined();
      expect(invitee()).toBeUndefined();
      expect(prisma.rows.session).toHaveLength(1); // the senior's
      expect(invitations()[0].status).toBe('PENDING');
      expect(enrollments()).toHaveLength(1);
      await step('activate', { token, code: codeNow(secret) }).expect(200);
    });

    it('creates an active junior admin, with MFA on, and signs them in', async () => {
      const { user, activation, accessToken } = await joined();

      expect(activation.body).toEqual({
        accessToken: expect.any(String) as string,
        tokenType: 'Bearer',
        expiresIn: 900,
        user: {
          id: user.id as string,
          firstName: 'Nimal',
          lastName: null,
          email: INVITEE,
          role: 'JUNIOR_SUPER_ADMIN',
        },
        recoveryCodes: expect.any(Array) as string[],
      });
      expect((activation.body as Row).recoveryCodes).toHaveLength(10);
      expect(cookieOf(activation)).toMatch(
        /ceylora_refresh=.*HttpOnly.*Secure/,
      );
      // MFA is done, so the browser is remembered as well.
      expect(String(activation.headers['set-cookie'])).toMatch(
        /ceylora_device=\d+\.[\w-]{43};.*HttpOnly.*Secure/,
      );
      expect(user).toMatchObject({ isActive: true, isEmailVerified: true });
      expect(prisma.rows.adminMfa[0]).toMatchObject({
        userId: user.id as string,
        activatedAt: START,
      });
      expect(invitations()[0]).toMatchObject({
        status: 'ACCEPTED',
        acceptedAt: START,
      });
      expect(enrollments()).toHaveLength(0);

      // The session passes the MFA check, but this role manages nobody.
      expectCode(
        await call('get', 'admin/accounts', accessToken),
        403,
        'FORBIDDEN',
      );
      const refreshed = await request(app.getHttpServer())
        .post('/api/auth/refresh')
        .set('Cookie', cookieOf(activation)!.split(';')[0]);
      expect(refreshed.status).toBe(200);
    });

    it('lets the new admin sign in again with password and MFA only', async () => {
      const { secret } = await joined();
      advance(2 * STEP_MS);
      const credentials = { email: INVITEE, password: PASSWORD };

      await call('post', 'auth/login', undefined, credentials).expect(401);
      const { body } = await call(
        'post',
        'auth/admin/login',
        undefined,
        credentials,
      ).expect(200);
      expect(body).toMatchObject({ status: 'MFA_REQUIRED' });
      const { challengeToken } = body as { challengeToken: string };
      await call('post', 'auth/admin/mfa/verify', undefined, {
        challengeToken,
        code: codeNow(secret),
      }).expect(200);
    });

    it('works once, even for simultaneous requests', async () => {
      const { token } = await invited();
      const secret = secretOf(await accept(token).expect(200));
      const body = { token, code: codeNow(secret) };

      const responses = await Promise.all(
        [1, 2, 3].map(() => step('activate', body)),
      );

      expect(responses.map((r) => r.status).toSorted((a, b) => a - b)).toEqual([
        200, 400, 400,
      ]);
      expectCode(await step('validate', { token }), 400, 'INVALID_INVITATION');
      expectCode(await accept(token), 400, 'INVALID_INVITATION');
      expect(prisma.rows.user.filter((u) => u.email === INVITEE)).toHaveLength(
        1,
      );
    });

    it('honours only the latest password and authenticator', async () => {
      const { token } = await invited();
      const first = secretOf(await accept(token).expect(200));
      const second = secretOf(
        await accept(token, { password: 'Cardamom#2027' }).expect(200),
      );

      expectCode(
        await step('activate', { token, code: codeNow(first) }),
        401,
        'INVALID_MFA_CODE',
      );
      await step('activate', { token, code: codeNow(second) }).expect(200);
      const [account] = prisma.rows.authAccount.filter(
        (a) => a.userId === invitee()!.id,
      );
      expect(await verifyHash(account.passwordHash, 'Cardamom#2027')).toBe(
        true,
      );
    });

    it('needs the password step first', async () => {
      const { token } = await invited();

      expectCode(
        await step('activate', { token, code: '123456' }),
        409,
        'INVITATION_NOT_STARTED',
      );
      expect(invitations()[0].status).toBe('PENDING');
    });

    it('never touches a customer who registered in the meantime', async () => {
      const { token } = await invited();
      const secret = secretOf(await accept(token).expect(200));
      const customer = addUser('CUSTOMER', { email: INVITEE });
      const before = structuredClone([customer, prisma.rows.userRole]);

      expectCode(
        await step('activate', { token, code: codeNow(secret) }),
        409,
        'EMAIL_ALREADY_REGISTERED',
      );
      expectCode(await accept(token), 409, 'EMAIL_ALREADY_REGISTERED');

      expect([invitee(), prisma.rows.userRole]).toEqual(before);
      expect(prisma.rows.adminMfa).toHaveLength(0);
      await call('post', 'auth/login', undefined, {
        email: INVITEE,
        password: PASSWORD,
      }).expect(200);
    });

    it('rolls everything back if a late step fails', async () => {
      const { token } = await invited();
      const secret = secretOf(await accept(token).expect(200));
      prisma.failNextWrite = 'adminSession';

      await step('activate', { token, code: codeNow(secret) }).expect(500);

      expect(invitee()).toBeUndefined();
      expect(prisma.rows.mfaRecoveryCode).toHaveLength(0);
      expect(invitations()[0].status).toBe('PENDING');
      await step('activate', { token, code: codeNow(secret) }).expect(200);
    });

    it('logs no token, password, secret or code', async () => {
      const { token, secret, activation } = await joined();
      const { recoveryCodes } = activation.body as { recoveryCodes: string[] };

      const output = logged.join('\n');
      expect(output).toContain('accepted by user');
      for (const value of [
        token,
        hashSecureToken(token),
        PASSWORD,
        codeNow(secret),
        'otpauth',
        ...recoveryCodes,
      ]) {
        expect(output).not.toContain(value);
      }
    });
  });

  describe('access', () => {
    const ID = randomUUID();
    const routes: ['get' | 'post', string][] = [
      ['post', 'admin/invitations'],
      ['get', 'admin/invitations'],
      ['get', `admin/invitations/${ID}`],
      ['post', `admin/invitations/${ID}/resend`],
      ['post', `admin/invitations/${ID}/revoke`],
      ['get', 'admin/accounts'],
      ['get', 'admin/audit-logs'],
      ['get', `admin/audit-logs/${ID}`],
      ['get', `admin/accounts/${ID}`],
      ['post', `admin/accounts/${ID}/activate`],
      ['post', `admin/accounts/${ID}/deactivate`],
      ['post', `admin/accounts/${ID}/revoke-sessions`],
    ];

    it.each(routes)(
      'limits %s %s to senior admins with MFA',
      async (method, path) => {
        const body = method === 'post' ? { email: INVITEE } : undefined;
        const junior = await sessionFor(addUser('JUNIOR_SUPER_ADMIN'));
        const customer = await sessionFor(addUser('CUSTOMER'), false);
        const withoutMfa = await sessionFor(senior, false);

        expectCode(
          await call(method, path, undefined, body),
          401,
          'UNAUTHORIZED',
        );
        expectCode(await call(method, path, junior, body), 403, 'FORBIDDEN');
        expectCode(await call(method, path, customer, body), 403, 'FORBIDDEN');
        expectCode(
          await call(method, path, withoutMfa, body),
          403,
          'MFA_REQUIRED',
        );
        expect(invitations()).toHaveLength(0);
      },
    );
  });

  describe('managing admin accounts', () => {
    it('lists admins only, with their status and no secrets', async () => {
      addUser('CUSTOMER');
      advance(1000);
      const { user } = await joined();

      const { body } = await call('get', 'admin/accounts', seniorToken).expect(
        200,
      );

      expect(body).toMatchObject({ total: 2, page: 1, pageSize: 20 });
      const { items } = body as { items: Row[] };
      expect(items).toHaveLength(2);
      expect(items[0]).toEqual({
        id: user.id as string,
        firstName: 'Nimal',
        lastName: null,
        email: INVITEE,
        role: 'JUNIOR_SUPER_ADMIN',
        isActive: true,
        isEmailVerified: true,
        mfaEnabled: true,
        mfaLockedUntil: null,
        activeSessions: 1,
        lastSignInAt: new Date().toISOString(),
        createdAt: new Date().toISOString(),
      });
      expect(items[1]).toMatchObject({ id: senior.id, mfaEnabled: false });
    });

    it('shows details, and hides customers', async () => {
      const { user } = await joined();

      const { body } = await call(
        'get',
        `admin/accounts/${user.id}`,
        seniorToken,
      ).expect(200);

      expect(body).toMatchObject({
        mfaActivatedAt: START.toISOString(),
        recoveryCodesRemaining: 10,
      });
      expect(JSON.stringify(body)).not.toMatch(/hash|secret|v1\./i);
      for (const id of [addUser('CUSTOMER').id, randomUUID()]) {
        expectCode(
          await call('get', `admin/accounts/${id}`, seniorToken),
          404,
          'ADMIN_NOT_FOUND',
        );
      }
    });

    it('deactivates at once: tokens, refresh, pending logins and new logins', async () => {
      const { user, accessToken, activation, secret } = await joined();
      advance(2 * STEP_MS);
      const credentials = { email: INVITEE, password: PASSWORD };
      const login = await call(
        'post',
        'auth/admin/login',
        undefined,
        credentials,
      ).expect(200);
      const { challengeToken } = login.body as { challengeToken: string };
      const refresh = () =>
        request(app.getHttpServer())
          .post('/api/auth/refresh')
          .set('Cookie', cookieOf(activation)!.split(';')[0]);
      const finishLogin = () =>
        call('post', 'auth/admin/mfa/verify', undefined, {
          challengeToken,
          code: codeNow(secret),
        });

      const { body } = await accountAction(user.id, 'deactivate').expect(200);

      expect(body).toMatchObject({ isActive: false, activeSessions: 0 });
      expectCode(
        await call('get', 'admin/accounts', accessToken),
        403,
        'ACCOUNT_DISABLED',
      );
      expect((await refresh()).status).toBe(401);
      expectCode(await finishLogin(), 401, 'INVALID_CHALLENGE');
      await call('post', 'auth/admin/login', undefined, credentials).expect(
        401,
      );

      // Reactivation restores the account, not its sessions or logins.
      const active = await accountAction(user.id, 'activate').expect(200);
      expect(active.body).toMatchObject({ isActive: true, activeSessions: 0 });
      expectCode(
        await call('get', 'admin/accounts', accessToken),
        401,
        'SESSION_REVOKED',
      );
      expect((await refresh()).status).toBe(401);
      expectCode(await finishLogin(), 401, 'INVALID_CHALLENGE');
      const again = await call(
        'post',
        'auth/admin/login',
        undefined,
        credentials,
      ).expect(200);
      expect(again.body).toMatchObject({ status: 'MFA_REQUIRED' });
    });

    it('is safe to repeat', async () => {
      const junior = addUser('JUNIOR_SUPER_ADMIN');
      for (const action of [
        'deactivate',
        'deactivate',
        'activate',
        'activate',
      ]) {
        await accountAction(junior.id, action).expect(200);
      }
      expect(junior.isActive).toBe(true);
    });

    it('revokes sessions without disabling the account', async () => {
      const junior = addUser('JUNIOR_SUPER_ADMIN');
      const tokens = [await sessionFor(junior), await sessionFor(junior)];

      const { body } = await accountAction(junior.id, 'revoke-sessions').expect(
        200,
      );

      expect(body).toEqual({ revokedSessions: 2 });
      for (const token of tokens) {
        expectCode(
          await call('get', 'admin/accounts', token),
          401,
          'SESSION_REVOKED',
        );
      }
      expect(junior.isActive).toBe(true);
      await call('get', 'admin/accounts', seniorToken).expect(200);
    });

    it.each(['activate', 'deactivate', 'revoke-sessions'])(
      'cannot %s a senior admin, a customer or nobody',
      async (action) => {
        const customer = addUser('CUSTOMER');
        const other = addUser('SENIOR_SUPER_ADMIN');

        for (const id of [senior.id, other.id]) {
          expectCode(
            await accountAction(id, action),
            403,
            'SENIOR_ADMIN_PROTECTED',
          );
        }
        for (const id of [customer.id, randomUUID()]) {
          expectCode(await accountAction(id, action), 404, 'ADMIN_NOT_FOUND');
        }
        expect([senior, other, customer].map((u) => u.isActive)).toEqual([
          true,
          true,
          true,
        ]);
      },
    );

    it('never loses the last active senior admin, even in a race', async () => {
      const other = addUser('SENIOR_SUPER_ADMIN');
      const otherToken = await sessionFor(other);

      const responses = await Promise.all([
        accountAction(other.id, 'deactivate'),
        accountAction(senior.id, 'deactivate', otherToken),
        accountAction(senior.id, 'deactivate'),
      ]);

      for (const response of responses) {
        expectCode(response, 403, 'SENIOR_ADMIN_PROTECTED');
      }
      await call('get', 'admin/accounts', seniorToken).expect(200);
      await call('get', 'admin/accounts', otherToken).expect(200);
    });
  });

  describe('audit log', () => {
    const events = () => prisma.rows.auditLog;
    const actions = () => events().map((e) => e.action as string);
    const senderInfo = { ipAddress: expect.any(String) as string };
    const read = (query = '', token = seniorToken) =>
      call('get', `admin/audit-logs${query}`, token);

    /** Signs INVITEE in up to the MFA step. */
    const challenge = async () => {
      const { body } = await call('post', 'auth/admin/login', undefined, {
        email: INVITEE,
        password: PASSWORD,
      }).expect(200);
      return (body as { challengeToken: string }).challengeToken;
    };
    const mfa = (path: string, body: object, token?: string) =>
      call('post', `auth/admin/mfa/${path}`, token, body);

    it('records each invitation step once, by the right actor', async () => {
      const { id, token } = await invited();
      await invitationAction(id, 'resend').expect(200);
      await step('validate', { token }).expect(400);
      const live = mailer.lastToken();
      const secret = secretOf(await accept(live).expect(200));
      await step('activate', { token: live, code: codeNow(secret, 50) });
      expect(events()).toHaveLength(2);
      await step('activate', { token: live, code: codeNow(secret) }).expect(
        200,
      );
      const newAdmin = invitee()!.id as string;
      const second = await invite('other@ceylora.example').expect(201);
      const { id: otherId } = (second.body as { invitation: Row }).invitation;
      await invitationAction(otherId as string, 'revoke').expect(200);

      const expiresAt = new Date(START.getTime() + INVITATION_TTL_MS);
      const metadata = { expiresAt: expiresAt.toISOString() };
      const by = (actorUserId: unknown, action: string, targetId: unknown) => ({
        ...senderInfo,
        actorUserId,
        action,
        targetId,
        result: 'SUCCESS',
      });
      expect(events()).toEqual(
        [
          { ...by(senior.id, 'ADMIN_INVITATION_CREATED', id), metadata },
          { ...by(senior.id, 'ADMIN_INVITATION_RESENT', id), metadata },
          by(newAdmin, 'ADMIN_MFA_ACTIVATED', newAdmin),
          by(newAdmin, 'ADMIN_INVITATION_ACCEPTED', id),
          { ...by(senior.id, 'ADMIN_INVITATION_CREATED', otherId), metadata },
          by(senior.id, 'ADMIN_INVITATION_REVOKED', otherId),
        ].map((e) => expect.objectContaining(e) as Row),
      );
    });

    it('records recovery codes, regeneration and the attempt limit', async () => {
      const { secret, activation, user } = await joined();
      const { recoveryCodes, accessToken } = activation.body as {
        recoveryCodes: string[];
        accessToken: string;
      };
      advance(2 * STEP_MS);
      events().length = 0;

      const recovery = {
        challengeToken: await challenge(),
        recoveryCode: recoveryCodes[0],
      };
      await mfa('recover', recovery).expect(200);
      await mfa('recover', recovery).expect(401);
      await mfa(
        'recovery-codes',
        { code: codeNow(secret) },
        accessToken,
      ).expect(200);
      const challengeToken = await challenge();
      for (let i = 0; i < 7; i++) {
        await mfa('verify', { challengeToken, code: codeNow(secret, 50) });
      }

      const own = {
        actorUserId: user.id,
        targetId: user.id,
        targetType: 'USER',
      };
      expect(events()).toEqual([
        expect.objectContaining({
          ...own,
          action: 'ADMIN_RECOVERY_CODE_USED',
          metadata: { remaining: 9 },
        }),
        expect.objectContaining({
          ...own,
          action: 'ADMIN_RECOVERY_CODES_REGENERATED',
        }),
        expect.objectContaining({
          ...own,
          action: 'ADMIN_MFA_LIMIT_REACHED',
          result: 'DENIED',
          metadata: { attempts: 5 },
        }),
      ]);
    });

    it('records account changes once, and only real ones', async () => {
      const junior = addUser('JUNIOR_SUPER_ADMIN');
      await sessionFor(junior);
      await sessionFor(junior);
      for (const action of [
        'activate',
        'deactivate',
        'deactivate',
        'activate',
        'revoke-sessions',
      ]) {
        await accountAction(junior.id, action).expect(200);
      }

      const by = { actorUserId: senior.id, targetId: junior.id };
      expect(events()).toEqual([
        expect.objectContaining({
          ...by,
          action: 'ADMIN_ACCOUNT_DEACTIVATED',
          metadata: { sessionsRevoked: 2 },
        }),
        expect.objectContaining({ ...by, action: 'ADMIN_ACCOUNT_ACTIVATED' }),
        expect.objectContaining({
          ...by,
          action: 'ADMIN_SESSIONS_REVOKED',
          metadata: { sessionsRevoked: 0 },
        }),
      ]);
    });

    it('records an attempt to change a senior admin', async () => {
      const other = addUser('SENIOR_SUPER_ADMIN');
      await accountAction(other.id, 'deactivate').expect(403);
      await accountAction(randomUUID(), 'deactivate').expect(404);

      expect(events()).toEqual([
        expect.objectContaining({
          action: 'ADMIN_ACCOUNT_CHANGE_DENIED',
          result: 'DENIED',
          actorUserId: senior.id,
          targetId: other.id,
          metadata: { operation: 'DEACTIVATE' },
        }),
      ]);
    });

    it('records refused users by route and reason, without repeats', async () => {
      const customer = addUser('CUSTOMER');
      const token = await sessionFor(customer, false);
      const withoutMfa = await sessionFor(senior, false);
      for (let i = 0; i < 4; i++) await read('', token).expect(403);
      await accountAction(randomUUID(), 'activate', token).expect(403);
      await read('', withoutMfa).expect(403);
      await call('get', 'admin/audit-logs').expect(401);
      await read('', 'not.a.token').expect(401);
      advance(60_000);
      await read('', token).expect(403);

      expect(
        events().map((e) => [e.actorUserId, e.targetId, e.metadata]),
      ).toEqual([
        [
          customer.id,
          'AuditLogsController.list',
          { reason: 'ROLE_NOT_ALLOWED', omitted: 0 },
        ],
        [
          customer.id,
          'AdminAccountsController.activate',
          { reason: 'ROLE_NOT_ALLOWED', omitted: 0 },
        ],
        [
          senior.id,
          'AuditLogsController.list',
          { reason: 'MFA_REQUIRED', omitted: 0 },
        ],
        [
          customer.id,
          'AuditLogsController.list',
          { reason: 'ROLE_NOT_ALLOWED', omitted: 3 },
        ],
      ]);
      expect(new Set(actions())).toEqual(new Set(['AUTHORIZATION_DENIED']));
    });

    it('takes the actor from the session, whatever the request claims', async () => {
      const claimed = randomUUID();
      await call('post', 'admin/invitations', seniorToken, {
        email: INVITEE,
        actorUserId: claimed,
      }).expect(400);
      expect(events()).toHaveLength(0);
      await invite().set('X-User-Id', claimed).expect(201);

      expect(events()[0].actorUserId).toBe(senior.id);
      expect(JSON.stringify(events())).not.toContain(claimed);
    });

    it('stores no secret, even if the client puts one in its user agent', async () => {
      const { token, secret, activation } = await joined();
      await accountAction(invitee()!.id, 'revoke-sessions')
        .set('User-Agent', `curl/8 ${seniorToken}`)
        .expect(200);

      const stored = JSON.stringify(events());
      const { recoveryCodes, accessToken } = activation.body as {
        recoveryCodes: string[];
        accessToken: string;
      };
      expect(stored).toContain('curl/8');
      for (const value of [
        token,
        hashSecureToken(token),
        PASSWORD,
        INVITEE,
        accessToken,
        ...seniorToken.split('.'),
        codeNow(secret),
        cookieOf(activation)!.split(/[=;]/)[1],
        ...recoveryCodes,
      ]) {
        expect(stored).not.toContain(value);
      }
    });

    describe('when the record cannot be saved', () => {
      const snapshot = () => {
        const { auditLog: _, ...rest } = prisma.rows;
        return structuredClone(rest);
      };
      const cases: Record<string, () => Promise<() => request.Test>> = {
        'invitation creation': async () => () => invite(),
        'invitation resend': async () => {
          const { id } = await invited();
          return () => invitationAction(id, 'resend');
        },
        'invitation revoke': async () => {
          const { id } = await invited();
          return () => invitationAction(id, 'revoke');
        },
        'invitation acceptance': async () => {
          const { token } = await invited();
          const secret = secretOf(await accept(token).expect(200));
          return () => step('activate', { token, code: codeNow(secret) });
        },
        'account deactivation': async () => {
          const { user } = await joined();
          return () => accountAction(user.id, 'deactivate');
        },
        'session revocation': async () => {
          const { user } = await joined();
          return () => accountAction(user.id, 'revoke-sessions');
        },
      };

      it.each(Object.keys(cases))('undoes %s', async (name) => {
        const send = await cases[name]();
        const before = snapshot();
        const emails = mailer.invitations.length;
        prisma.failNextWrite = 'auditLog';

        const response = await send();

        expect(response.status).toBe(500);
        expect(snapshot()).toEqual(before);
        expect(mailer.invitations).toHaveLength(emails);
      });

      it('undoes a recovery-code login, so the code still works', async () => {
        const { activation } = await joined();
        const [recoveryCode] = (activation.body as { recoveryCodes: string[] })
          .recoveryCodes;
        const challengeToken = await challenge();
        prisma.failNextWrite = 'auditLog';

        const failed = await mfa('recover', { challengeToken, recoveryCode });

        expect(failed.status).toBe(500);
        expect(cookieOf(failed)).toBeUndefined();
        await mfa('recover', { challengeToken, recoveryCode }).expect(200);
      });

      it('checks no code if the attempt limit cannot be recorded', async () => {
        const { secret } = await joined();
        advance(2 * STEP_MS);
        const challengeToken = await challenge();
        for (let i = 0; i < 4; i++) {
          await mfa('verify', { challengeToken, code: codeNow(secret, 50) });
        }
        prisma.failNextWrite = 'auditLog';

        await mfa('verify', { challengeToken, code: codeNow(secret) }).expect(
          500,
        );
      });

      it('still refuses access, and logs the loss', async () => {
        const token = await sessionFor(addUser('CUSTOMER'), false);
        prisma.failNextWrite = 'auditLog';

        expectCode(await read('', token), 403, 'FORBIDDEN');

        expect(events()).toHaveLength(0);
        expect(logged.join('\n')).toContain(
          'Audit record lost: AUTHORIZATION_DENIED',
        );
      });
    });

    describe('reading', () => {
      /** Records 1 to 5, the last two at the same moment. */
      const seed = () =>
        [0, 1000, 2000, 3000, 3000].map((ms, i) =>
          prisma.insert('auditLog', {
            id: `00000000-0000-4000-8000-00000000000${i + 1}`,
            actorUserId: i % 2 ? senior.id : null,
            action: i < 2 ? 'ADMIN_MFA_ACTIVATED' : 'ADMIN_SESSIONS_REVOKED',
            targetType: 'USER',
            targetId: `target-${i + 1}`,
            result: 'SUCCESS',
            metadata: { sessionsRevoked: i, password: 'leaked' },
            createdAt: new Date(START.getTime() + ms),
          }),
        );
      const list = async (query: string) => {
        const { body } = await read(query).expect(200);
        const { items, nextCursor } = body as {
          items: Row[];
          nextCursor: string | null;
        };
        const ids = items.map((i) => Number((i.id as string).at(-1)));
        return { ids, items, nextCursor };
      };

      it.each([
        [2, [[5, 4], [3, 2], [1]]],
        // Splits the two records that share a time.
        [1, [[5], [4], [3], [2], [1]]],
      ])('pages newest first, %i at a time', async (pageSize, pages) => {
        seed();
        const seen: number[][] = [];
        let cursor: string | null = null;
        do {
          const page = await list(
            `?pageSize=${pageSize}${cursor ? `&cursor=${cursor}` : ''}`,
          );
          seen.push(page.ids);
          cursor = page.nextCursor;
        } while (cursor);

        expect(seen).toEqual(pages);
      });

      it('filters by actor, action, target, result and time', async () => {
        seed();
        const from = (ms: number) =>
          new Date(START.getTime() + ms).toISOString();
        for (const [query, ids] of [
          [`?actorUserId=${senior.id}`, [4, 2]],
          ['?action=ADMIN_MFA_ACTIVATED', [2, 1]],
          ['?targetType=USER&targetId=target-3', [3]],
          ['?targetType=INVITATION', []],
          ['?result=DENIED', []],
          [`?from=${from(1000)}&to=${from(3000)}`, [3, 2]],
          ['?from=2026-12-30T15:30:02%2B05:30', [5, 4, 3]],
          [`?action=ADMIN_SESSIONS_REVOKED&actorUserId=${senior.id}`, [4]],
        ] as [string, number[]][]) {
          expect([query, (await list(query)).ids]).toEqual([query, ids]);
        }
      });

      it('drops stored metadata that its action does not allow', async () => {
        seed();
        const { items } = await list('');

        expect(items[0].metadata).toEqual({ sessionsRevoked: 4 });
        expect(items.at(-1)!.metadata).toEqual({});
        expect(JSON.stringify(items)).not.toContain('leaked');
      });

      it.each([
        'pageSize=0',
        'pageSize=101',
        'cursor=abc',
        `cursor=${'A'.repeat(200)}`,
        'actorUserId=1',
        'action=NOPE',
        'targetType=NOPE',
        'targetId=x',
        'targetType=USER&targetId=a%20b',
        'from=yesterday',
        'from=2026-12-30T10:00:00',
        'from=2026-12-31T00:00:00Z&to=2026-12-30T00:00:00Z',
        'sort=id',
      ])('rejects ?%s', async (query) => {
        await read(`?${query}`).expect(400);
      });

      it('shows one record', async () => {
        const [first] = seed();

        const { body } = await read(`/${first.id}`).expect(200);

        expect(body).toEqual({
          id: first.id as string,
          actorUserId: null,
          action: 'ADMIN_MFA_ACTIVATED',
          targetType: 'USER',
          targetId: 'target-1',
          result: 'SUCCESS',
          ipAddress: null,
          userAgent: null,
          metadata: {},
          createdAt: START.toISOString(),
        });
        expectCode(await read(`/${randomUUID()}`), 404, 'AUDIT_LOG_NOT_FOUND');
        await read('/1').expect(400);
      });

      it.each(['post', 'put', 'patch', 'delete'] as const)(
        'has no %s route',
        async (method) => {
          const [{ id }] = seed();
          for (const path of ['', `/${id}`]) {
            await request(app.getHttpServer())
              [method](`/api/admin/audit-logs${path}`)
              .set('Authorization', `Bearer ${seniorToken}`)
              .expect(404);
          }
          expect(events()).toHaveLength(5);
        },
      );
    });
  });

  it('applies the rate limits', async () => {
    await app.close();
    await createApp(true);
    const statusesOf = async (n: number, send: () => request.Test) => {
      const statuses: number[] = [];
      for (let i = 0; i < n; i++) statuses.push((await send()).status);
      return statuses;
    };

    expect((await statusesOf(6, () => invite())).at(-1)).toBe(429);
    const guess = () => step('validate', { token: 'A'.repeat(43) });
    const guesses = await statusesOf(11, guess);
    expect(guesses.slice(0, 10)).toEqual(Array(10).fill(400));
    expect(guesses[10]).toBe(429);
  });
});
