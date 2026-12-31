import { Global, type INestApplication, Logger, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash, verify } from 'argon2';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import { configureApp } from '../app.setup.js';
import { AuthModule } from '../auth/auth.module.js';
import {
  MAX_RESETS_PER_HOUR,
  PASSWORD_RESET_TTL_MS,
  RESET_COOLDOWN_MS,
} from '../auth/customer-password.service.js';
import { hashSecureToken } from '../auth/secure-token.js';
import { TokenService } from '../auth/token.service.js';
import { AuthorizationModule } from '../authorization/authorization.module.js';
import {
  Mailer,
  type PasswordChangedMessage,
  type PasswordResetMessage,
} from '../mail/mailer.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { CustomersModule } from './customers.module.js';

/*
 * Profiles, passwords and customer accounts over real HTTP, guards, crypto
 * and JWTs, on an in-memory stand-in for the database. Real SQL and row-lock
 * races are in test/customer-management.e2e-spec.ts.
 */

const PASSWORD = 'Cinnamon#2026';
const NEW_PASSWORD = 'Cardamom#2027';
const START = new Date('2026-12-31T10:00:00.000Z');
const UNKNOWN_ID = '00000000-0000-4000-8000-000000000000';
const env = {
  NODE_ENV: 'test',
  EMAIL_VERIFICATION_URL: 'http://localhost:5173/verify-email',
  PASSWORD_RESET_URL: 'https://ceylora.example/reset?lang=en',
  JWT_ACCESS_SECRET: 'unit-test-secret-that-is-at-least-32-chars',
  JWT_ACCESS_TTL_SECONDS: 900,
  REFRESH_TOKEN_TTL_DAYS: 7,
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
  resets: PasswordResetMessage[] = [];
  sendEmailVerification = () => Promise.resolve();
  sendAdminInvitation = () => Promise.resolve();
  sendPasswordReset = (message: PasswordResetMessage) => {
    if (this.error) return Promise.reject(this.error);
    this.resets.push(message);
    return Promise.resolve();
  };
  notices: PasswordChangedMessage[] = [];
  noticeError?: Error;
  sendPasswordChanged = (message: PasswordChangedMessage) => {
    if (this.noticeError) return Promise.reject(this.noticeError);
    this.notices.push(message);
    return Promise.resolve();
  };
  lastToken = () =>
    new URL(this.resets.at(-1)!.resetUrl).hash.replace('#token=', '');
}

describe('Customer management', () => {
  let app: INestApplication<App>;
  let prisma: InMemoryPrisma;
  let mailer: FakeMailer;
  let passwordHash: string;
  let logged: string[];
  let customer: Row;
  let token: string;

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
    prisma = new InMemoryPrisma();
    mailer = new FakeMailer();
    @Global()
    @Module({
      providers: [{ provide: PrismaService, useValue: prisma }],
      exports: [PrismaService],
    })
    class InMemoryPrismaModule {}
    const moduleRef = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
          load: [() => env],
        }),
        InMemoryPrismaModule,
        AuthModule,
        CustomersModule,
        AuthorizationModule,
      ],
    })
      .overrideProvider(Mailer)
      .useValue(mailer)
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication();
    configureApp(app);
    await app.init();
    for (const name of [
      'SENIOR_SUPER_ADMIN',
      'JUNIOR_SUPER_ADMIN',
      'CUSTOMER',
    ]) {
      prisma.insert('role', { name });
    }
    customer = addUser('CUSTOMER');
    token = await sessionFor(customer);
  });

  afterEach(async () => {
    await app.close();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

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

  async function sessionFor(user: Row, mfa = false): Promise<string> {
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
    method: 'get' | 'post' | 'patch',
    path: string,
    body?: object,
    bearer = token,
  ) => {
    const req = request(app.getHttpServer())
      [method](`/api/${path}`)
      .set('Authorization', `Bearer ${bearer}`);
    return method === 'get' ? req : req.send(body ?? {});
  };
  const liveSessions = (user = customer) =>
    prisma.rows.session.filter(
      (s) => s.userId === user.id && !(s.revokedAt as Date | null),
    ).length;
  const stored = (user = customer) =>
    prisma.rows.user.find((u) => u.id === user.id)!;
  const hashOf = (user = customer) =>
    prisma.rows.authAccount.find((a) => a.userId === user.id)!
      .passwordHash as string;
  const events = () => prisma.rows.auditLog.map((r) => r.action as string);
  const code = (response: request.Response) =>
    (response.body as { code?: string }).code;

  describe('profile', () => {
    it('returns the caller, without internal fields', async () => {
      const { body, headers } = await call('get', 'customers/me').expect(200);

      expect(body).toEqual({
        id: customer.id,
        firstName: 'Asha',
        lastName: null,
        email: customer.email,
        phoneNumber: null,
        isEmailVerified: true,
        createdAt: START.toISOString(),
      });
      expect(headers['cache-control']).toBe('no-store');
    });

    it('updates only the given fields, and clears optional ones', async () => {
      const change = { lastName: ' Perera ', phoneNumber: '+94771234567' };
      const updated = await call('patch', 'customers/me', change).expect(200);
      expect(updated.body).toMatchObject({
        firstName: 'Asha',
        lastName: 'Perera',
        phoneNumber: '+94771234567',
      });

      await call('patch', 'customers/me', {
        lastName: null,
        phoneNumber: ' ',
      }).expect(200);
      expect(stored()).toMatchObject({
        firstName: 'Asha',
        lastName: null,
        phoneNumber: null,
      });
    });

    it.each([
      {},
      { firstName: null },
      { firstName: ' ' },
      { firstName: 'x'.repeat(101) },
      { phoneNumber: '1'.repeat(21) },
      { lastName: 'A\r\nB' },
      { id: UNKNOWN_ID, firstName: 'X' },
      { email: 'other@ceylora.example' },
      { isActive: true },
      { isEmailVerified: true },
      { role: 'SENIOR_SUPER_ADMIN' },
      { passwordHash: 'x' },
    ])('refuses %j', async (body) => {
      const before = { ...stored() };
      await call('patch', 'customers/me', body).expect(400);
      expect(stored()).toEqual(before);
    });

    it('is for signed-in customers only', async () => {
      const senior = addUser('SENIOR_SUPER_ADMIN');
      const admin = await sessionFor(senior, true);

      await call('get', 'customers/me', undefined, 'garbage').expect(401);
      await call('get', 'customers/me', undefined, admin).expect(403);
      await call('patch', 'customers/me', { firstName: 'X' }, admin).expect(
        403,
      );
    });
  });

  describe('password change', () => {
    const change = (currentPassword = PASSWORD, newPassword = NEW_PASSWORD) =>
      call('post', 'customers/me/password', { currentPassword, newPassword });

    it('sets the password, ends every session and records it', async () => {
      await sessionFor(customer);

      const response = await change().expect(204);

      expect(await verify(hashOf(), NEW_PASSWORD)).toBe(true);
      expect(hashOf()).toMatch(/^\$argon2id\$/);
      expect(liveSessions()).toBe(0);
      expect(code(await call('get', 'customers/me').expect(401))).toBe(
        'SESSION_REVOKED',
      );
      expect(String(response.headers['set-cookie'])).toContain('1970');
      expect(prisma.rows.auditLog).toMatchObject([
        {
          action: 'CUSTOMER_PASSWORD_CHANGED',
          actorUserId: customer.id,
          targetId: customer.id,
          metadata: { sessionsRevoked: 2 },
        },
      ]);
    });

    it('refuses a wrong current password, and records that', async () => {
      const response = await change('Wrong#Pass1').expect(400);

      expect(code(response)).toBe('CURRENT_PASSWORD_INCORRECT');
      expect(hashOf()).toBe(passwordHash);
      expect(liveSessions()).toBe(1);
      expect(events()).toEqual(['CUSTOMER_PASSWORD_CHANGE_DENIED']);
    });

    it.each([
      [PASSWORD, PASSWORD],
      [PASSWORD, 'weak'],
      ['', NEW_PASSWORD],
    ])('refuses invalid input: %j to %j', async (current, next) => {
      await change(current, next).expect(400);
      expect(hashOf()).toBe(passwordHash);
      expect(events()).toEqual([]);
    });

    it('changes nothing if the audit record cannot be saved', async () => {
      prisma.failNextWrite = 'auditLog';

      await change().expect(500);

      expect(hashOf()).toBe(passwordHash);
      expect(liveSessions()).toBe(1);
    });

    it('makes an outstanding reset link useless', async () => {
      await forgot();
      await change().expect(204);

      await reset(mailer.lastToken()).expect(400);
    });
  });

  async function forgot(email = customer.email as string) {
    const response = await call('post', 'auth/forgot-password', { email });
    // The email is sent after the response.
    await new Promise((resolve) => setImmediate(resolve));
    return response;
  }
  const reset = (resetToken: string, password = NEW_PASSWORD) =>
    call('post', 'auth/reset-password', { token: resetToken, password });

  describe('password reset', () => {
    it('emails a link and stores only the hash of its token', async () => {
      expect((await forgot()).status).toBe(202);

      const [message] = mailer.resets;
      const raw = mailer.lastToken();
      expect(message).toEqual({
        to: customer.email,
        resetUrl: `${env.PASSWORD_RESET_URL}#token=${raw}`,
        expiresAt: new Date(START.getTime() + PASSWORD_RESET_TTL_MS),
      });
      expect(prisma.rows.passwordResetToken).toMatchObject([
        { userId: customer.id, tokenHash: hashSecureToken(raw) },
      ]);
      expect(JSON.stringify(prisma.rows)).not.toContain(raw);
      expect(events()).toEqual(['CUSTOMER_PASSWORD_RESET_REQUESTED']);
    });

    it('answers alike for everyone, but only emails active customers', async () => {
      const refused = [
        'nobody@ceylora.example',
        addUser('CUSTOMER', { isActive: false }).email as string,
        addUser('SENIOR_SUPER_ADMIN').email as string,
        addUser('JUNIOR_SUPER_ADMIN').email as string,
      ];
      const google = addUser('CUSTOMER');
      prisma.rows.authAccount.find((a) => a.userId === google.id)!.provider =
        'GOOGLE';
      const known = await forgot();

      for (const email of [...refused, google.email as string]) {
        const response = await forgot(email);
        expect(response.status).toBe(known.status);
        expect(response.body).toEqual(known.body);
      }
      expect(mailer.resets.map((m) => m.to)).toEqual([customer.email]);
      expect(prisma.rows.passwordResetToken).toHaveLength(1);
    });

    it('answers alike if the email cannot be sent, without logging the link', async () => {
      mailer.error = new Error('rejected https://ceylora.example/#token=abc');

      expect((await forgot()).status).toBe(202);

      expect(logged.join('\n')).toContain(
        'Failed to send the password reset email',
      );
      expect(logged.join('\n')).not.toContain('token=');
    });

    it('names the database, not the email, if the link cannot be stored', async () => {
      prisma.failNextWrite = 'passwordResetToken';

      expect((await forgot()).status).toBe(202);

      expect(mailer.resets).toEqual([]);
      expect(logged.join('\n')).toContain('Failed to store the password reset');
      expect(logged.join('\n')).not.toContain('email for user');
    });

    it('keeps the previous link and the allowance when emails fail', async () => {
      await forgot();
      const delivered = mailer.lastToken();
      mailer.error = new Error('provider down');
      for (let i = 0; i < MAX_RESETS_PER_HOUR + 1; i++) {
        vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
        await forgot();
      }
      mailer.error = undefined;
      await forgot(); // Failures still start the cooldown.
      expect(mailer.resets).toHaveLength(1);

      await reset(delivered).expect(200);
      vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
      await forgot();
      expect(mailer.resets).toHaveLength(2);
      await reset(mailer.lastToken(), 'Another#Pass1').expect(200);
    });

    it('does not let a slow email cancel a newer link', async () => {
      const send = mailer.sendPasswordReset;
      let finishFirst = () => {};
      mailer.sendPasswordReset = () =>
        new Promise((resolve) => (finishFirst = resolve));
      await forgot();
      mailer.sendPasswordReset = send;
      vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
      await forgot();

      finishFirst();
      await new Promise((resolve) => setImmediate(resolve));

      await reset(mailer.lastToken()).expect(200);
    });

    it('limits emails per account, and the last link stays valid meanwhile', async () => {
      for (let i = 0; i < MAX_RESETS_PER_HOUR + 3; i++) {
        await forgot();
        await forgot(); // Within the cooldown.
        vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
      }
      expect(mailer.resets).toHaveLength(MAX_RESETS_PER_HOUR);
      const last = mailer.lastToken();

      vi.setSystemTime(START.getTime() + PASSWORD_RESET_TTL_MS - 1);
      await forgot();
      expect(mailer.resets).toHaveLength(MAX_RESETS_PER_HOUR);
      await reset(last).expect(200);
    });

    it('sets the password, ends every session, verifies the email and records it', async () => {
      stored().isEmailVerified = false;
      await sessionFor(customer);
      await forgot();

      const response = await reset(mailer.lastToken()).expect(200);

      expect(await verify(hashOf(), NEW_PASSWORD)).toBe(true);
      expect(liveSessions()).toBe(0);
      expect(stored().isEmailVerified).toBe(true);
      expect(JSON.stringify(response.body)).not.toMatch(/accessToken/);
      expect(prisma.rows.auditLog.at(-1)).toMatchObject({
        action: 'CUSTOMER_PASSWORD_RESET',
        actorUserId: null,
        targetId: customer.id,
        metadata: { sessionsRevoked: 2 },
      });
    });

    it('refuses used, replaced, expired and unknown links alike', async () => {
      await forgot();
      const replaced = mailer.lastToken();
      vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
      await forgot();
      const used = mailer.lastToken();
      const answers = [await reset(replaced)];
      await reset(used).expect(200);
      answers.push(await reset(used, 'Another#Pass1'));
      vi.setSystemTime(Date.now() + RESET_COOLDOWN_MS);
      await forgot();
      vi.setSystemTime(Date.now() + PASSWORD_RESET_TTL_MS);
      answers.push(
        await reset(mailer.lastToken(), 'Another#Pass1'),
        await reset('A'.repeat(43)),
      );

      for (const { status, body } of answers) {
        expect(status).toBe(400);
        expect(body).toEqual(answers[0].body);
      }
      expect(await verify(hashOf(), NEW_PASSWORD)).toBe(true);
    });

    it('refuses a link once the account is disabled or became an admin', async () => {
      await forgot();
      stored().isActive = false;
      await reset(mailer.lastToken()).expect(400);

      stored().isActive = true;
      prisma.rows.userRole.find((r) => r.userId === customer.id)!.roleId =
        prisma.rows.role.find((r) => r.name === 'JUNIOR_SUPER_ADMIN')!.id;
      await reset(mailer.lastToken()).expect(400);
      expect(hashOf()).toBe(passwordHash);
    });

    it('lets a link work once when used twice at the same time', async () => {
      await forgot();
      const raw = mailer.lastToken();

      const results = await Promise.all([reset(raw), reset(raw)]);

      expect(results.map((r) => r.status).toSorted((a, b) => a - b)).toEqual([
        200, 400,
      ]);
    });

    it('keeps the link usable if the change fails', async () => {
      await forgot();
      prisma.failNextWrite = 'auditLog';

      await reset(mailer.lastToken()).expect(500);
      expect(hashOf()).toBe(passwordHash);
      expect(liveSessions()).toBe(1);
      await reset(mailer.lastToken()).expect(200);
    });

    it.each([
      ['forgot-password', { email: 'not-an-email' }],
      ['forgot-password', { email: 'a@b.example', admin: true }],
      ['reset-password', { token: 'short', password: NEW_PASSWORD }],
      ['reset-password', { token: 'A'.repeat(43), password: 'weak' }],
      [
        'reset-password',
        { token: 'A'.repeat(43), password: NEW_PASSWORD, userId: UNKNOWN_ID },
      ],
    ])('refuses invalid input to %s: %j', async (path, body) => {
      await call('post', `auth/${path}`, body).expect(400);
    });
  });

  describe('admin access', () => {
    let senior: Row;
    let seniorToken: string;
    let juniorToken: string;
    beforeEach(async () => {
      senior = addUser('SENIOR_SUPER_ADMIN');
      seniorToken = await sessionFor(senior, true);
      juniorToken = await sessionFor(addUser('JUNIOR_SUPER_ADMIN'), true);
    });
    const list = async (query = '', bearer = seniorToken) => {
      const response = await call(
        'get',
        `admin/customers${query}`,
        undefined,
        bearer,
      ).expect(200);
      return response.body as { items: Row[]; total: number };
    };
    const act = (action: string, bearer = seniorToken, id = customer.id) =>
      call('post', `admin/customers/${id}/${action}`, {}, bearer);

    it('lists customers only, newest first, in pages', async () => {
      vi.setSystemTime(START.getTime() + 1000);
      const newer = addUser('CUSTOMER', { isActive: false });

      const all = await list();
      expect(all.total).toBe(2);
      expect(all.items.map((c) => c.id)).toEqual([newer.id, customer.id]);
      expect(Object.keys(all.items[0]).toSorted()).toEqual([
        'createdAt',
        'firstName',
        'id',
        'isActive',
        'isEmailVerified',
        'lastName',
      ]);
      const second = await list('?page=2&pageSize=1');
      expect(second).toMatchObject({ total: 2, page: 2, pageSize: 1 });
      expect(second.items.map((c) => c.id)).toEqual([customer.id]);
      expect((await list('?status=active')).items).toHaveLength(1);
      expect((await list('?status=inactive')).items[0].id).toBe(newer.id);
    });

    it('searches parts of names, but only whole emails and phones', async () => {
      const nimal = addUser('CUSTOMER', {
        firstName: 'Nimal',
        lastName: 'Perera',
        email: 'n_p@ceylora.example',
        phoneNumber: '+94771234567',
      });
      const find = (search: string) =>
        list(`?search=${encodeURIComponent(search)}`, juniorToken);
      for (const search of [
        'nim',
        'perera NIMAL',
        'N_P@ceylora.example',
        '+94771234567',
        'nimal +94771234567',
      ]) {
        const { items } = await find(search);
        expect(items.map((c) => c.id)).toEqual([nimal.id]);
      }
      // Parts would let a hidden value be worked out letter by letter.
      for (const search of ['n_p@', 'ceylora.example', '+9477', '1234567']) {
        expect((await find(search)).total).toBe(0);
      }
      expect((await list('?search=nimal%20silva')).total).toBe(0);
      expect((await list('?search=%20')).total).toBe(2);
    });

    it.each(['page=0', 'pageSize=101', 'status=x', 'role=CUSTOMER'])(
      'refuses the query %s',
      async (query) => {
        await call(
          'get',
          `admin/customers?${query}`,
          undefined,
          seniorToken,
        ).expect(400);
      },
    );

    it('records every opening of details, by either admin role', async () => {
      const open = (bearer: string) =>
        call(
          'get',
          `admin/customers/${String(customer.id)}`,
          undefined,
          bearer,
        );

      for (const bearer of [juniorToken, juniorToken, seniorToken]) {
        const { body } = await open(bearer).expect(200);
        expect(body).toMatchObject({ email: customer.email });
      }
      await list('', juniorToken);

      expect(events()).toEqual(Array(3).fill('CUSTOMER_DETAILS_VIEWED'));
      expect(prisma.rows.auditLog[2]).toMatchObject({
        actorUserId: senior.id,
        targetId: customer.id,
        metadata: {},
      });
    });

    it('shows no details if the view cannot be recorded', async () => {
      prisma.failNextWrite = 'auditLog';

      const response = await call(
        'get',
        `admin/customers/${String(customer.id)}`,
        undefined,
        juniorToken,
      ).expect(500);

      expect(JSON.stringify(response.body)).not.toContain(customer.email);
    });

    it('shows details, and hides admins behind the answer for unknown ids', async () => {
      const get = (id: unknown) =>
        call('get', `admin/customers/${String(id)}`, undefined, juniorToken);

      const { body } = await get(customer.id).expect(200);
      expect(body).toMatchObject({
        id: customer.id,
        activeSessions: 1,
        lastSignInAt: START.toISOString(),
      });
      expect(JSON.stringify(body)).not.toMatch(/hash/i);
      const unknown = await get(UNKNOWN_ID).expect(404);
      const admin = await get(senior.id).expect(404);
      expect(admin.body).toEqual(unknown.body);
      await get('not-an-id').expect(400);
    });

    it('lets junior admins look but change nothing, and records attempts', async () => {
      expect((await list('', juniorToken)).total).toBe(1);

      for (const action of ['activate', 'deactivate', 'revoke-sessions']) {
        await act(action, juniorToken).expect(403);
      }
      expect(stored().isActive).toBe(true);
      expect(liveSessions()).toBe(1);
      expect(events()).toEqual(Array(3).fill('AUTHORIZATION_DENIED'));
    });

    it('is closed to customers and visitors', async () => {
      for (const path of ['', `/${customer.id as string}`]) {
        await call('get', `admin/customers${path}`).expect(403);
        await call('get', `admin/customers${path}`, undefined, 'x').expect(401);
      }
      await act('deactivate', token).expect(403);
    });

    it('deactivates: sessions end, sign-in stops, once in the audit log', async () => {
      const { body } = await act('deactivate').expect(200);
      expect(body).toMatchObject({ isActive: false, activeSessions: 0 });
      await act('deactivate').expect(200);

      expect(code(await call('get', 'customers/me').expect(403))).toBe(
        'ACCOUNT_DISABLED',
      );
      await call('post', 'auth/login', {
        email: customer.email as string,
        password: PASSWORD,
      }).expect(401);
      expect(
        prisma.rows.auditLog.filter(
          (r) => String(r.action) !== 'AUTHORIZATION_DENIED',
        ),
      ).toMatchObject([
        {
          action: 'CUSTOMER_ACCOUNT_DEACTIVATED',
          actorUserId: senior.id,
          targetId: customer.id,
          metadata: { sessionsRevoked: 1 },
        },
      ]);
    });

    it('activates again without bringing old sessions back', async () => {
      await act('deactivate').expect(200);
      await act('activate').expect(200);
      await act('activate').expect(200);

      await call('get', 'customers/me').expect(401);
      await call('post', 'auth/login', {
        email: customer.email as string,
        password: PASSWORD,
      }).expect(200);
      expect(events()).toEqual([
        'CUSTOMER_ACCOUNT_DEACTIVATED',
        'CUSTOMER_ACCOUNT_ACTIVATED',
      ]);
    });

    it('revokes sessions without disabling the account', async () => {
      const { body } = await act('revoke-sessions').expect(200);

      expect(body).toEqual({ revokedSessions: 1 });
      expect(stored().isActive).toBe(true);
      await call('get', 'customers/me').expect(401);
      expect(events()).toEqual(['CUSTOMER_SESSIONS_REVOKED']);
    });

    it('cannot change an admin through a customer route', async () => {
      for (const action of ['activate', 'deactivate', 'revoke-sessions']) {
        await act(action, seniorToken, senior.id).expect(404);
      }
      expect(stored(senior).isActive).toBe(true);
      expect(liveSessions(senior)).toBe(1);
    });

    it('changes nothing if the audit record cannot be saved', async () => {
      prisma.failNextWrite = 'auditLog';

      await act('deactivate').expect(500);

      expect(stored().isActive).toBe(true);
      expect(liveSessions()).toBe(1);
    });
  });

  describe('password changed notice', () => {
    const change = (currentPassword = PASSWORD) =>
      call('post', 'customers/me/password', {
        currentPassword,
        newPassword: NEW_PASSWORD,
      });

    it('tells the owner after a change, with nothing secret', async () => {
      await change().expect(204);

      expect(mailer.notices).toEqual([
        { to: customer.email, changedAt: START },
      ]);
    });

    it('tells the owner after a reset, once', async () => {
      await forgot();
      const raw = mailer.lastToken();

      await reset(raw).expect(200);
      await reset(raw).expect(400);

      expect(mailer.notices).toEqual([
        { to: customer.email, changedAt: START },
      ]);
    });

    it('sends nothing if nothing changed', async () => {
      await change('Wrong#Pass1').expect(400);
      await reset('A'.repeat(43)).expect(400);
      prisma.failNextWrite = 'auditLog';
      await change().expect(500);

      expect(mailer.notices).toEqual([]);
    });

    it('keeps the change if the email fails, and logs no details', async () => {
      mailer.noticeError = new Error(`refused ${String(customer.email)}`);

      await change().expect(204);
      await new Promise((resolve) => setImmediate(resolve));

      expect(await verify(hashOf(), NEW_PASSWORD)).toBe(true);
      const log = logged.join('\n');
      expect(log).toContain('Failed to send the password changed notice');
      expect(log).not.toContain('refused');
    });

    it('does not wait for the email', async () => {
      mailer.sendPasswordChanged = () => new Promise(() => {});

      await change().expect(204);
    });
  });

  it('never logs passwords or reset tokens', async () => {
    await forgot();
    const raw = mailer.lastToken();
    await reset(raw).expect(200);

    for (const secret of [raw, hashSecureToken(raw), NEW_PASSWORD, hashOf()]) {
      expect(logged.join('\n')).not.toContain(secret);
      expect(JSON.stringify(prisma.rows.auditLog)).not.toContain(secret);
    }
  });
});
