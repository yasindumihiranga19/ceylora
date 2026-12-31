import { Global, type INestApplication, Logger, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash } from 'argon2';
import { randomUUID } from 'node:crypto';
import { toDataURL } from 'qrcode';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from '../app.setup.js';
import { AuthModule } from '../auth/auth.module.js';
import { hashSecureToken } from '../auth/secure-token.js';
import { AuthorizationModule } from '../authorization/authorization.module.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AdminAuthModule } from './admin-auth.module.js';
import { LOCK_MS } from './mfa.service.js';
import { normalizeRecoveryCode } from './recovery-codes.js';
import { totpCode, totpStepAt } from './totp.js';

/*
 * The whole HTTP flow with the real controllers, guards, crypto and JWTs, on
 * an in-memory stand-in for Prisma. It runs transactions one at a time, so
 * real row-lock races are covered by test/admin-auth.e2e-spec.ts instead.
 */

const PASSWORD = 'Cinnamon#2026';
const START = new Date('2026-12-30T10:00:00.000Z');
const STEP_MS = 30_000;
const env = {
  NODE_ENV: 'test',
  EMAIL_VERIFICATION_URL: 'http://localhost:5173/verify-email',
  JWT_ACCESS_SECRET: 'unit-test-secret-that-is-at-least-32-chars',
  JWT_ACCESS_TTL_SECONDS: 900,
  REFRESH_TOKEN_TTL_DAYS: 7,
  MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
  CORS_ORIGINS: [],
  TRUST_PROXY: [],
};

// Password hashing is real; only the upgrade of the cheap test hash is off.
vi.mock('argon2', async (original) => ({
  ...(await original<typeof import('argon2')>()),
  needsRehash: () => false,
}));

type Row = Record<string, any>;
type Where = Record<string, any>;

const isPlain = (value: unknown): value is Row =>
  typeof value === 'object' && value !== null && !(value instanceof Date);

/** The subset of Prisma's filters this feature uses. */
const matches = (row: Row, where: Where): boolean =>
  Object.entries(where).every(([field, wanted]) => {
    if (field === 'OR') {
      return (wanted as Where[]).some((option) => matches(row, option));
    }
    const value = row[field] ?? null;
    if (!isPlain(wanted)) return value === wanted;
    return Object.entries(wanted).every(([operator, operand]) => {
      if (operator === 'not') return value !== operand;
      if (value === null) return false;
      if (operator === 'lt') return value < operand;
      if (operator === 'lte') return value <= operand;
      if (operator === 'gt') return value > operand;
      throw new Error(`Unsupported filter: ${operator}`);
    });
  });

class Table {
  rows: Row[] = [];

  constructor(
    private readonly key: string,
    private readonly relations: (row: Row, args: any) => Row = () => ({}),
    /** Column defaults the database would apply. */
    private readonly defaults: Row = {},
  ) {}

  private find(where: Where) {
    return this.rows.find((row) => matches(row, where));
  }
  private write(row: Row, data: Row) {
    for (const [field, value] of Object.entries(data)) {
      row[field] = isPlain(value) ? row[field] + value.increment : value;
    }
  }

  async findUnique(args: { where: Where }): Promise<Row | null> {
    await Promise.resolve();
    const row = this.find(args.where);
    return row ? { ...row, ...this.relations(row, args) } : null;
  }
  /** For the check at the end of a customer login. */
  async findFirst(args: { where: Where }): Promise<Row | null> {
    const { accounts, ...where } = args.where;
    const row = await this.findUnique({ where });
    const wanted = (accounts as { some: Where }).some;
    const owned = (row?.accounts ?? []) as Row[];
    return owned.some((account) => matches(account, wanted)) ? row : null;
  }
  async findUniqueOrThrow(args: { where: Where }): Promise<Row> {
    const row = await this.findUnique(args);
    if (!row) throw new Error('Not found');
    return row;
  }
  async create({ data }: { data: Row }): Promise<Row> {
    await Promise.resolve();
    const row = {
      id: randomUUID(),
      createdAt: new Date(),
      ...this.defaults,
      ...data,
    };
    this.rows.push(row);
    return row;
  }
  async createMany(args: { data: Row[]; skipDuplicates?: boolean }) {
    const fresh = args.data.filter(
      (row) => !row[this.key] || !this.find({ [this.key]: row[this.key] }),
    );
    for (const data of fresh) await this.create({ data });
    return { count: fresh.length };
  }
  async updateMany({ where, data }: { where: Where; data: Row }) {
    await Promise.resolve();
    const found = this.rows.filter((row) => matches(row, where));
    for (const row of found) this.write(row, data);
    return { count: found.length };
  }
  async update(args: { where: Where; data: Row }) {
    const { count } = await this.updateMany(args);
    if (count !== 1) throw new Error('Not found');
    return {};
  }
  async count({ where }: { where: Where }) {
    await Promise.resolve();
    return this.rows.filter((row) => matches(row, where)).length;
  }
}

class InMemoryPrisma {
  private queue: Promise<unknown> = Promise.resolve();

  readonly user: Table = new Table('id', (row, { select }) => ({
    adminMfa: this.adminMfa.rows.find((mfa) => mfa.userId === row.id) ?? null,
    sessions: this.session.rows.filter(
      (session) =>
        session.userId === row.id && session.id === select?.sessions?.where?.id,
    ),
  }));
  readonly session: Table = new Table('id', (row) => ({
    user: this.user.rows.find((user) => user.id === row.userId),
  }));
  readonly adminLoginChallenge: Table = new Table('id', (row) => ({
    user: {
      ...this.user.rows.find((user) => user.id === row.userId),
      adminMfa:
        this.adminMfa.rows.find((mfa) => mfa.userId === row.userId) ?? null,
    },
  }));
  readonly adminMfa = new Table('userId', undefined, { failedAttempts: 0 });
  readonly mfaRecoveryCode = new Table('id');
  readonly adminSession = new Table('sessionId');
  readonly authAccount = Object.assign(new Table('id'), {
    /** For remembering a browser: the account behind a live session. */
    findFirst: async ({ where }: { where: Where }): Promise<Row | null> => {
      await Promise.resolve();
      const { sessions } = where.user as { sessions?: { some: Where } };
      const session = this.session.rows.find(
        (row) => sessions && matches(row, sessions.some),
      );
      const user = this.user.rows.find((row) => row.id === session?.userId);
      return user ? { ...(user.accounts as Row[])[0], user } : null;
    },
  });
  readonly auditLog = new Table('id');

  private get tables(): Table[] {
    return [
      this.user,
      this.session,
      this.adminLoginChallenge,
      this.adminMfa,
      this.mfaRecoveryCode,
      this.adminSession,
      this.auditLog,
    ];
  }

  /** Only used for row locks, which transactions in turn make unnecessary. */
  $queryRaw(): Promise<unknown[]> {
    return Promise.resolve([]);
  }

  $transaction<T>(run: (tx: this) => Promise<T>): Promise<T> {
    const result = this.queue.then(async () => {
      const before = this.tables.map((table) => structuredClone(table.rows));
      try {
        return await run(this);
      } catch (error) {
        this.tables.forEach((table, i) => (table.rows = before[i]));
        throw error;
      }
    });
    this.queue = result.catch(() => undefined);
    return result;
  }
}

/** Independent of the production encoder, as an authenticator app would be. */
const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

describe('Admin authentication flow', () => {
  let app: INestApplication<App>;
  let prisma: InMemoryPrisma;
  let passwordHash: string;
  let logged: string[];

  async function createApp(throttle = false) {
    prisma = new InMemoryPrisma();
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
        AuthorizationModule,
      ],
    });
    if (!throttle) {
      builder = builder
        .overrideGuard(ThrottlerGuard)
        .useValue({ canActivate: () => true });
    }
    app = (await builder.compile()).createNestApplication();
    configureApp(app);
    await app.init();
  }

  beforeAll(async () => {
    // Cheap settings: this file signs in about a hundred times.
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
    for (const level of ['log', 'warn', 'error'] as const) {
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

  const post = (path: string, body: object, token?: string) => {
    const req = request(app.getHttpServer()).post(`/api/auth/${path}`);
    if (token) void req.set('Authorization', `Bearer ${token}`);
    return req.send(body);
  };
  const cookieOf = (response: request.Response): string | undefined =>
    (response.headers['set-cookie'] as unknown as string[] | undefined)?.[0];

  const addUser = (role: string, overrides: Row = {}) => {
    const id = randomUUID();
    const user: Row = {
      id,
      firstName: 'Asha',
      lastName: null,
      email: `${id}@ceylora.example`,
      isActive: true,
      isEmailVerified: true,
      roles: [{ role: { name: role } }],
      accounts: [{ id: randomUUID(), passwordHash }],
      ...overrides,
    };
    prisma.user.rows.push(user);
    return user;
  };

  const signIn = async (user: Row): Promise<string> => {
    const response = await post('admin/login', {
      email: user.email,
      password: PASSWORD,
    }).expect(200);
    return (response.body as { challengeToken: string }).challengeToken;
  };

  const codeNow = (secret: Buffer, offset = 0) =>
    totpCode(secret, totpStepAt(new Date()) + offset);

  /** An admin with MFA on, and time moved past the activation code. */
  async function enrolledAdmin(role = 'SENIOR_SUPER_ADMIN') {
    const user = addUser(role);
    const challengeToken = await signIn(user);
    const setup = await post('admin/mfa/setup', { challengeToken }).expect(200);
    const { manualEntryKey } = setup.body as { manualEntryKey: string };
    const secret = decodeBase32(manualEntryKey);
    const activation = await post('admin/mfa/activate', {
      challengeToken,
      code: codeNow(secret),
    }).expect(200);
    advance(2 * STEP_MS);
    const { recoveryCodes, accessToken } = activation.body as {
      recoveryCodes: string[];
      accessToken: string;
    };
    return { user, secret, recoveryCodes, accessToken, setup, activation };
  }

  const verify = (challengeToken: string, code: string) =>
    post('admin/mfa/verify', { challengeToken, code });
  const recover = (challengeToken: string, recoveryCode: string) =>
    post('admin/mfa/recover', { challengeToken, recoveryCode });
  const expectCode = (
    response: request.Response,
    status: number,
    code: string,
  ) =>
    expect([response.status, (response.body as Row).code]).toEqual([
      status,
      code,
    ]);

  describe('enrollment', () => {
    it('answers the first password step with an enrollment challenge only', async () => {
      const user = addUser('JUNIOR_SUPER_ADMIN');

      const response = await post('admin/login', {
        email: user.email,
        password: PASSWORD,
      }).expect(200);

      expect(response.body).toEqual({
        status: 'MFA_ENROLLMENT_REQUIRED',
        challengeToken: expect.any(String) as string,
        expiresIn: 300,
      });
      expect(response.headers['cache-control']).toBe('no-store');
      expect(cookieOf(response)).toBeUndefined();
      expect(prisma.session.rows).toHaveLength(0);
      const { challengeToken } = response.body as { challengeToken: string };
      expect(prisma.adminLoginChallenge.rows[0].tokenHash).toBe(
        hashSecureToken(challengeToken),
      );
    });

    it('returns a QR code, URI and manual key for one secret, stored encrypted', async () => {
      const user = addUser('SENIOR_SUPER_ADMIN');
      const response = await post('admin/mfa/setup', {
        challengeToken: await signIn(user),
      }).expect(200);
      const body = response.body as Record<string, string>;

      const uri = new URL(body.otpauthUri);
      const secret = uri.searchParams.get('secret') ?? '';
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
      expect(body.manualEntryKey.replaceAll(' ', '')).toBe(secret);
      expect(body.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);
      expect(body.qrCodeDataUrl).toBe(await toDataURL(body.otpauthUri));
      expect(response.headers['cache-control']).toBe('no-store');

      const [stored] = prisma.adminMfa.rows;
      expect(stored.activatedAt ?? null).toBeNull();
      expect(stored.secretEncrypted).toMatch(/^v1\./);
      expect(JSON.stringify(stored)).not.toContain(secret);
    });

    it('stays off until the first code is correct', async () => {
      const user = addUser('SENIOR_SUPER_ADMIN');
      const challengeToken = await signIn(user);
      const setup = await post('admin/mfa/setup', { challengeToken });
      const secret = decodeBase32(
        (setup.body as { manualEntryKey: string }).manualEntryKey,
      );

      const wrong = await post('admin/mfa/activate', {
        challengeToken,
        code: codeNow(secret, 50),
      });
      expectCode(wrong, 401, 'INVALID_MFA_CODE');
      expect(prisma.adminMfa.rows[0].activatedAt ?? null).toBeNull();
      expect(prisma.session.rows).toHaveLength(0);
      expect(prisma.mfaRecoveryCode.rows).toHaveLength(0);

      // The same challenge can still be used to try again.
      const right = await post('admin/mfa/activate', {
        challengeToken,
        code: codeNow(secret),
      }).expect(200);
      expect(prisma.adminMfa.rows[0].activatedAt).toBeInstanceOf(Date);
      expect(cookieOf(right)).toMatch(/ceylora_refresh=.*HttpOnly.*Secure/);
      expect(right.body).toMatchObject({
        tokenType: 'Bearer',
        user: { id: user.id, role: 'SENIOR_SUPER_ADMIN' },
      });
      expect(
        (right.body as { recoveryCodes: string[] }).recoveryCodes,
      ).toHaveLength(10);
    });

    it('honours only the latest secret if setup is repeated', async () => {
      const challengeToken = await signIn(addUser('SENIOR_SUPER_ADMIN'));
      const keys: Buffer[] = [];
      for (let i = 0; i < 2; i++) {
        const { body } = await post('admin/mfa/setup', { challengeToken });
        keys.push(
          decodeBase32((body as { manualEntryKey: string }).manualEntryKey),
        );
      }

      await post('admin/mfa/activate', {
        challengeToken,
        code: codeNow(keys[0]),
      }).expect(401);
      await post('admin/mfa/activate', {
        challengeToken,
        code: codeNow(keys[1]),
      }).expect(200);
    });

    it('never replaces an active authenticator through a password login', async () => {
      const { user, secret } = await enrolledAdmin();
      const before = prisma.adminMfa.rows[0].secretEncrypted as string;
      const challengeToken = await signIn(user);

      expectCode(
        await post('admin/mfa/setup', { challengeToken }),
        409,
        'MFA_ALREADY_ENROLLED',
      );
      expectCode(
        await post('admin/mfa/activate', {
          challengeToken,
          code: codeNow(secret),
        }),
        409,
        'MFA_ALREADY_ENROLLED',
      );
      expect(prisma.adminMfa.rows[0].secretEncrypted).toBe(before);
    });

    it('refuses to verify or recover before enrollment', async () => {
      const challengeToken = await signIn(addUser('SENIOR_SUPER_ADMIN'));

      const notEnrolled = [
        await verify(challengeToken, '123456'),
        await recover(challengeToken, 'ABCD-EFGH-JKLM-NPQR'),
        await post('admin/mfa/activate', { challengeToken, code: '123456' }),
      ];
      for (const response of notEnrolled) {
        expectCode(response, 409, 'MFA_NOT_ENROLLED');
      }
      expect(prisma.session.rows).toHaveLength(0);
    });
  });

  describe('password step', () => {
    it('gives every rejected account the same 401', async () => {
      const admin = addUser('SENIOR_SUPER_ADMIN');
      const attempts = [
        { email: admin.email, password: 'Wrong#Pass1' },
        { email: 'nobody@ceylora.example', password: PASSWORD },
        { email: addUser('CUSTOMER').email, password: PASSWORD },
        {
          email: addUser('SENIOR_SUPER_ADMIN', { isActive: false }).email,
          password: PASSWORD,
        },
        { email: addUser('x', { roles: [] }).email, password: PASSWORD },
      ];

      for (const attempt of attempts) {
        const response = await post('admin/login', attempt);
        expect([response.status, response.body]).toEqual([
          401,
          {
            statusCode: 401,
            message: 'Invalid email or password',
            error: 'Unauthorized',
          },
        ]);
      }
      expect(prisma.adminLoginChallenge.rows).toHaveLength(0);
    });

    it('asks an admin to verify their email, only after a correct password', async () => {
      const { email } = addUser('JUNIOR_SUPER_ADMIN', {
        isEmailVerified: false,
      });

      expectCode(
        await post('admin/login', { email, password: PASSWORD }),
        403,
        'EMAIL_NOT_VERIFIED',
      );
      await post('admin/login', { email, password: 'Wrong#Pass1' }).expect(401);
    });

    it('does not let the challenge token act as an access token', async () => {
      const { user, secret } = await enrolledAdmin();
      const challengeToken = await signIn(user);

      await post(
        'admin/mfa/recovery-codes',
        { code: codeNow(secret) },
        challengeToken,
      ).expect(401);
    });

    it('still rejects admins at the customer login', async () => {
      const { user } = await enrolledAdmin();

      await post('login', { email: user.email, password: PASSWORD }).expect(
        401,
      );
    });
  });

  describe('authenticator codes', () => {
    it('completes the login with tokens for an MFA session', async () => {
      const { user, secret } = await enrolledAdmin('JUNIOR_SUPER_ADMIN');

      const response = await verify(await signIn(user), codeNow(secret)).expect(
        200,
      );

      expect(response.body).toEqual({
        accessToken: expect.any(String) as string,
        tokenType: 'Bearer',
        expiresIn: 900,
        user: {
          id: user.id,
          firstName: 'Asha',
          lastName: null,
          email: user.email,
          role: 'JUNIOR_SUPER_ADMIN',
        },
      });
      expect(cookieOf(response)).toContain('ceylora_refresh=');
      expect(prisma.adminSession.rows.at(-1)).toMatchObject({
        sessionId: prisma.session.rows.at(-1)?.id as string,
        mfaMethod: 'TOTP',
      });
    });

    it('tolerates one step of clock drift either way, and no more', async () => {
      const { user, secret } = await enrolledAdmin();

      for (const [offset, status] of [
        [-2, 401],
        [2, 401],
        [-1, 200],
        [1, 200],
      ]) {
        const response = await verify(
          await signIn(user),
          codeNow(secret, offset),
        );
        expect([offset, response.status]).toEqual([offset, status]);
      }
    });

    it('rejects a replayed code, and an older one after a newer', async () => {
      const { user, secret } = await enrolledAdmin();
      const code = codeNow(secret);
      await verify(await signIn(user), code).expect(200);
      const sessions = prisma.session.rows.length;

      expectCode(
        await verify(await signIn(user), code),
        401,
        'INVALID_MFA_CODE',
      );
      expectCode(
        await verify(await signIn(user), codeNow(secret, -1)),
        401,
        'INVALID_MFA_CODE',
      );
      expect(prisma.session.rows).toHaveLength(sessions);
    });

    it('rejects the activation code at the next login', async () => {
      const { user, secret } = await enrolledAdmin();
      vi.setSystemTime(START);

      await verify(await signIn(user), codeNow(secret)).expect(401);
    });

    it('accepts one of two simultaneous uses of a code', async () => {
      const { user, secret } = await enrolledAdmin();
      const challenges = [await signIn(user), await signIn(user)];
      const code = codeNow(secret);

      const responses = await Promise.all(
        challenges.map((challenge) => verify(challenge, code)),
      );

      expect(responses.map((r) => r.status).sort((a, b) => a - b)).toEqual([
        200, 401,
      ]);
    });
  });

  describe('challenge', () => {
    it('works once, for five minutes, and only if genuine', async () => {
      const { user, secret } = await enrolledAdmin();
      const used = await signIn(user);
      await verify(used, codeNow(secret)).expect(200);
      advance(STEP_MS);
      expectCode(await verify(used, codeNow(secret)), 401, 'INVALID_CHALLENGE');

      const stale = await signIn(user);
      advance(5 * 60 * 1000);
      expectCode(
        await verify(stale, codeNow(secret)),
        401,
        'INVALID_CHALLENGE',
      );

      expectCode(
        await verify('a'.repeat(43), codeNow(secret)),
        401,
        'INVALID_CHALLENGE',
      );
    });

    it('dies if the admin is disabled or demoted after the password step', async () => {
      const { user, secret } = await enrolledAdmin();
      const challenge = await signIn(user);

      user.isActive = false;
      expectCode(
        await verify(challenge, codeNow(secret)),
        401,
        'INVALID_CHALLENGE',
      );
      user.isActive = true;
      user.roles = [{ role: { name: 'CUSTOMER' } }];
      expectCode(
        await verify(challenge, codeNow(secret)),
        401,
        'INVALID_CHALLENGE',
      );
    });
  });

  describe('attempt limit', () => {
    it('locks MFA after five failures, even across logins and factors', async () => {
      const { user, secret, recoveryCodes } = await enrolledAdmin();
      const wrong = codeNow(secret, 50);
      for (let i = 0; i < 4; i++) {
        expectCode(
          await verify(await signIn(user), wrong),
          401,
          'INVALID_MFA_CODE',
        );
      }
      expectCode(
        await recover(await signIn(user), 'AAAA-AAAA-AAAA-AAAA'),
        401,
        'INVALID_MFA_CODE',
      );

      // Correct codes are refused too while locked.
      const challenge = await signIn(user);
      expectCode(await verify(challenge, codeNow(secret)), 429, 'MFA_LOCKED');
      expectCode(await recover(challenge, recoveryCodes[0]), 429, 'MFA_LOCKED');

      advance(LOCK_MS);
      await verify(await signIn(user), codeNow(secret)).expect(200);
    });

    it('starts counting again after a success', async () => {
      const { user, secret } = await enrolledAdmin();
      for (let round = 0; round < 2; round++) {
        for (let i = 0; i < 4; i++) {
          await verify(await signIn(user), codeNow(secret, 50)).expect(401);
        }
        await verify(await signIn(user), codeNow(secret)).expect(200);
        advance(STEP_MS);
      }
    });
  });

  describe('recovery codes', () => {
    it('stores hashes only', async () => {
      const { recoveryCodes } = await enrolledAdmin();
      const stored = JSON.stringify(prisma.mfaRecoveryCode.rows);

      expect(prisma.mfaRecoveryCode.rows).toHaveLength(10);
      for (const code of recoveryCodes) {
        expect(stored).not.toContain(code);
        expect(stored).not.toContain(normalizeRecoveryCode(code));
        expect(stored).toContain(hashSecureToken(normalizeRecoveryCode(code)));
      }
    });

    it('signs in once per code and records the use', async () => {
      const { user, recoveryCodes } = await enrolledAdmin();
      const [code] = recoveryCodes;

      const response = await recover(
        await signIn(user),
        code.toLowerCase().replaceAll('-', ''),
      ).expect(200);
      expect(response.body).toMatchObject({
        accessToken: expect.any(String) as string,
        recoveryCodesRemaining: 9,
      });
      expect(prisma.adminSession.rows.at(-1)?.mfaMethod).toBe('RECOVERY_CODE');
      expect(
        prisma.mfaRecoveryCode.rows.filter((row) => row.usedAt),
      ).toHaveLength(1);

      expectCode(
        await recover(await signIn(user), code),
        401,
        'INVALID_MFA_CODE',
      );
    });

    it('accepts one of two simultaneous redemptions', async () => {
      const { user, recoveryCodes } = await enrolledAdmin();
      const challenges = [await signIn(user), await signIn(user)];

      const responses = await Promise.all(
        challenges.map((challenge) => recover(challenge, recoveryCodes[0])),
      );

      expect(responses.map((r) => r.status).sort((a, b) => a - b)).toEqual([
        200, 401,
      ]);
    });

    it("rejects another admin's code", async () => {
      const first = await enrolledAdmin();
      const second = await enrolledAdmin();

      await recover(await signIn(first.user), second.recoveryCodes[0]).expect(
        401,
      );
    });

    it('regenerates with a fresh authenticator code and revokes the old set', async () => {
      const { user, secret, recoveryCodes, accessToken } =
        await enrolledAdmin();
      await recover(await signIn(user), recoveryCodes[0]).expect(200);

      const code = codeNow(secret);
      const response = await post(
        'admin/mfa/recovery-codes',
        { code },
        accessToken,
      ).expect(200);
      const fresh = (response.body as { recoveryCodes: string[] })
        .recoveryCodes;

      expect(fresh).toHaveLength(10);
      expect(response.headers['cache-control']).toBe('no-store');
      await recover(await signIn(user), recoveryCodes[1]).expect(401);
      await recover(await signIn(user), fresh[0]).expect(200);
      // The used code stays on record as used, not revoked.
      const used = prisma.mfaRecoveryCode.rows.filter((row) => row.usedAt);
      expect(used[0].revokedAt ?? null).toBeNull();

      // The same code cannot regenerate again.
      expectCode(
        await post('admin/mfa/recovery-codes', { code }, accessToken),
        401,
        'INVALID_MFA_CODE',
      );
    });

    it('does not regenerate for a session without the authenticator', async () => {
      const { user, recoveryCodes, secret } = await enrolledAdmin();
      const login = await recover(await signIn(user), recoveryCodes[0]);
      const { accessToken } = login.body as { accessToken: string };

      await post('admin/mfa/recovery-codes', {}, accessToken).expect(400);
      expectCode(
        await post(
          'admin/mfa/recovery-codes',
          { code: codeNow(secret, 50) },
          accessToken,
        ),
        401,
        'INVALID_MFA_CODE',
      );
      await recover(await signIn(user), recoveryCodes[1]).expect(200);
    });

    it('is closed to anonymous callers and customers', async () => {
      const customer = addUser('CUSTOMER');
      const login = await post('login', {
        email: customer.email,
        password: PASSWORD,
      }).expect(200);
      const { accessToken } = login.body as { accessToken: string };
      const body = { code: '123456' };

      expectCode(
        await post('admin/mfa/recovery-codes', body),
        401,
        'UNAUTHORIZED',
      );
      expectCode(
        await post('admin/mfa/recovery-codes', body, accessToken),
        403,
        'FORBIDDEN',
      );
      // Promotion does not turn the password-only session into an admin one.
      customer.roles = [{ role: { name: 'SENIOR_SUPER_ADMIN' } }];
      expectCode(
        await post('admin/mfa/recovery-codes', body, accessToken),
        403,
        'MFA_REQUIRED',
      );
      const cookie = cookieOf(login)?.split(';')[0] ?? '';
      await post('refresh', {}).set('Cookie', cookie).expect(401);
    });
  });

  it('refreshes and ends an admin session through the shared endpoints', async () => {
    const { activation, secret } = await enrolledAdmin();
    const cookie = (response: request.Response) =>
      cookieOf(response)?.split(';')[0] ?? '';

    const refreshed = await post('refresh', {})
      .set('Cookie', cookie(activation))
      .expect(200);
    const { accessToken } = refreshed.body as { accessToken: string };
    await post(
      'admin/mfa/recovery-codes',
      { code: codeNow(secret) },
      accessToken,
    ).expect(200);

    await post('logout', {}).set('Cookie', cookie(refreshed)).expect(204);
    expectCode(
      await post(
        'admin/mfa/recovery-codes',
        { code: codeNow(secret, 1) },
        accessToken,
      ),
      401,
      'SESSION_REVOKED',
    );
  });

  it('never logs secrets, URIs, codes or tokens', async () => {
    const { user, secret, recoveryCodes, setup, accessToken } =
      await enrolledAdmin();
    const code = codeNow(secret);
    const challenge = await signIn(user);
    await verify(challenge, codeNow(secret, 50));
    await verify(challenge, code).expect(200);
    await recover(await signIn(user), recoveryCodes[0]).expect(200);

    const output = logged.join('\n');
    expect(output).toContain('MFA activated');
    expect(output).toContain('Recovery code used');
    const { otpauthUri, manualEntryKey } = setup.body as Record<string, string>;
    for (const sensitive of [
      otpauthUri,
      'otpauth:',
      manualEntryKey,
      manualEntryKey.replaceAll(' ', ''),
      code,
      challenge,
      accessToken,
      PASSWORD,
      ...recoveryCodes,
    ]) {
      expect(output).not.toContain(sensitive);
    }
  });

  it('limits login to 5 and MFA steps to 10 requests per minute per IP', async () => {
    await app.close();
    await createApp(true);
    const attempt = { email: 'nobody@ceylora.example', password: 'x' };
    for (let i = 0; i < 5; i++) {
      await post('admin/login', attempt).expect(401);
    }
    await post('admin/login', attempt).expect(429);

    for (let i = 0; i < 10; i++) {
      await verify('a'.repeat(43), '123456').expect(401);
    }
    await verify('a'.repeat(43), '123456').expect(429);
  });
});
