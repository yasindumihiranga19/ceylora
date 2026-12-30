import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash } from 'argon2';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { totpCode, totpStepAt } from './../src/admin-auth/totp.js';
import { configureApp } from './../src/app.setup.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

/*
 * Needs the 20261230120000_admin_mfa migration on the test database. Covers
 * what the in-memory flow tests cannot: real storage, rollback and row locks.
 */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'admin-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';

const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

describe('Admin authentication (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let passwordHash: string;
  let counter = 0;

  const post = (path: string, body: object, token?: string) => {
    const req = request(app.getHttpServer()).post(`/api/auth/${path}`);
    if (token) void req.set('Authorization', `Bearer ${token}`);
    return req.send(body);
  };
  const cookieOf = (response: request.Response): string =>
    (
      (
        response.headers['set-cookie'] as unknown as string[] | undefined
      )?.[0] ?? ''
    ).split(';')[0];
  const statuses = (responses: request.Response[]) =>
    responses.map((r) => r.status).sort((a, b) => a - b);

  async function createUser(role: RoleName) {
    const { id: roleId } = await prisma.role.findUniqueOrThrow({
      where: { name: role },
    });
    const email = `${Date.now()}.${++counter}@${DOMAIN}`;
    const user = await prisma.user.create({
      data: {
        firstName: 'Admin',
        email,
        isEmailVerified: true,
        roles: { create: { roleId } },
      },
    });
    await prisma.authAccount.create({
      data: {
        userId: user.id,
        provider: 'EMAIL',
        providerAccountId: user.id,
        passwordHash,
      },
    });
    return { id: user.id, email };
  }

  const signIn = async (email: string): Promise<string> => {
    const { body } = await post('admin/login', {
      email,
      password: PASSWORD,
    }).expect(200);
    return (body as { challengeToken: string }).challengeToken;
  };

  async function enroll(role: RoleName = 'SENIOR_SUPER_ADMIN') {
    const user = await createUser(role);
    const challengeToken = await signIn(user.email);
    const setup = await post('admin/mfa/setup', { challengeToken }).expect(200);
    const secret = decodeBase32(
      (setup.body as { manualEntryKey: string }).manualEntryKey,
    );
    const activation = await post('admin/mfa/activate', {
      challengeToken,
      code: totpCode(secret, totpStepAt(new Date())),
    }).expect(200);
    const { recoveryCodes, accessToken } = activation.body as {
      recoveryCodes: string[];
      accessToken: string;
    };
    return { ...user, secret, recoveryCodes, accessToken, activation };
  }

  /** A usable code now, without waiting 30 seconds for the next one. */
  const freshCode = async (admin: { id: string; secret: Buffer }) => {
    await prisma.adminMfa.update({
      where: { userId: admin.id },
      data: { lastUsedStep: null },
    });
    return totpCode(admin.secret, totpStepAt(new Date()));
  };

  const deleteTestUsers = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  beforeAll(async () => {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication<INestApplication<App>>();
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    passwordHash = await hash(PASSWORD, { type: argon2id });
    await deleteTestUsers();
  });

  afterAll(async () => {
    await deleteTestUsers();
    await app.close();
  });

  it('enrolls, signs in with a code, refreshes and logs out', async () => {
    const admin = await enroll();
    const stored = await prisma.adminMfa.findUniqueOrThrow({
      where: { userId: admin.id },
    });
    expect(stored.activatedAt).not.toBeNull();
    expect(stored.secretEncrypted).toMatch(/^v1\./);

    const login = await post('admin/mfa/verify', {
      challengeToken: await signIn(admin.email),
      code: await freshCode(admin),
    }).expect(200);
    const refreshed = await post('refresh', {})
      .set('Cookie', cookieOf(login))
      .expect(200);
    const { accessToken } = refreshed.body as { accessToken: string };
    await post(
      'admin/mfa/recovery-codes',
      { code: await freshCode(admin) },
      accessToken,
    ).expect(200);
    await post('logout', {}).set('Cookie', cookieOf(refreshed)).expect(204);
    await post(
      'admin/mfa/recovery-codes',
      { code: '123456' },
      accessToken,
    ).expect(401);
  });

  it('issues nothing before MFA, and rolls back a failed code', async () => {
    const admin = await enroll();
    const sessions = () =>
      prisma.session.count({ where: { userId: admin.id } });
    const before = await sessions();
    const challengeToken = await signIn(admin.email);
    const code = await freshCode(admin);
    await post('admin/mfa/verify', {
      challengeToken,
      code: code === '000000' ? '000001' : '000000',
    }).expect(401);

    expect(await sessions()).toBe(before);
    await post('admin/mfa/verify', { challengeToken, code }).expect(200);
    await post('admin/mfa/verify', {
      challengeToken: await signIn(admin.email),
      code,
    }).expect(401);
  });

  it('rejects customers and disabled admins like a wrong password', async () => {
    const customer = await createUser('CUSTOMER');
    const disabled = await createUser('JUNIOR_SUPER_ADMIN');
    await prisma.user.update({
      where: { id: disabled.id },
      data: { isActive: false },
    });
    for (const { email } of [customer, disabled]) {
      await post('admin/login', { email, password: PASSWORD }).expect(401);
    }
    await post('login', {
      email: customer.email,
      password: PASSWORD,
    }).expect(200);
  });

  it('redeems a recovery code once under real concurrency', async () => {
    const admin = await enroll();
    const challenges = await Promise.all(
      Array.from({ length: 4 }, () => signIn(admin.email)),
    );

    const responses = await Promise.all(
      challenges.map((challengeToken) =>
        post('admin/mfa/recover', {
          challengeToken,
          recoveryCode: admin.recoveryCodes[0],
        }),
      ),
    );

    expect(statuses(responses)).toEqual([200, 401, 401, 401]);
    expect(
      await prisma.mfaRecoveryCode.count({
        where: { userId: admin.id, usedAt: { not: null } },
      }),
    ).toBe(1);
  });

  it('accepts a TOTP code once under real concurrency', async () => {
    const admin = await enroll();
    const challenges = await Promise.all(
      Array.from({ length: 4 }, () => signIn(admin.email)),
    );
    const code = await freshCode(admin);

    const responses = await Promise.all(
      challenges.map((challengeToken) =>
        post('admin/mfa/verify', { challengeToken, code }),
      ),
    );

    expect(statuses(responses)).toEqual([200, 401, 401, 401]);
  });

  it('checks at most five parallel guesses before locking', async () => {
    const admin = await enroll();
    const challengeToken = await signIn(admin.email);

    const responses = await Promise.all(
      Array.from({ length: 8 }, () =>
        post('admin/mfa/recover', {
          challengeToken,
          recoveryCode: 'AAAA-AAAA-AAAA-AAAA',
        }),
      ),
    );

    expect(statuses(responses)).toEqual([
      ...Array<number>(5).fill(401),
      ...Array<number>(3).fill(429),
    ]);
  });

  it('leaves one valid set after parallel regenerations', async () => {
    const admin = await enroll();
    const code = await freshCode(admin);

    const responses = await Promise.all(
      [1, 2].map(() =>
        post('admin/mfa/recovery-codes', { code }, admin.accessToken),
      ),
    );

    expect(statuses(responses)).toEqual([200, 401]);
    expect(
      await prisma.mfaRecoveryCode.count({
        where: { userId: admin.id, usedAt: null, revokedAt: null },
      }),
    ).toBe(10);
  });
});
