import { randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { RecoveryModule } from './../src/admin-recovery/recovery.module.js';
import { RecoveryService } from './../src/admin-recovery/recovery.service.js';
import { configureApp } from './../src/app.setup.js';
import { hashPassword } from './../src/auth/password.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import { PrismaService } from './../src/prisma/prisma.service.js';
import { codeForKey } from './support/authenticator.js';

/*
 * What the in-memory tests cannot show: real logins, roles and row locks.
 * Needs the 20261230220000_admin_recovery_keys migration on the test database.
 */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'recovery-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';

interface Login {
  accessToken: string;
  recoveryCodes: string[];
}

describe('Senior Admin recovery (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let recovery: RecoveryService;
  let passwordHash: string;
  let counter = 0;

  const post = (path: string, body: object = {}) =>
    request(app.getHttpServer()).post(`/api/${path}`).send(body);
  const accounts = (token: string) =>
    request(app.getHttpServer())
      .get('/api/admin/accounts')
      .set('Authorization', `Bearer ${token}`);
  const challenge = async (email: string) => {
    const { body } = await post('auth/admin/login', {
      email,
      password: PASSWORD,
    }).expect(200);
    return (body as { challengeToken: string }).challengeToken;
  };
  const verify = async (email: string, code: string) =>
    post('auth/admin/mfa/verify', {
      challengeToken: await challenge(email),
      code,
    });
  const enroll = async (role: RoleName = 'SENIOR_SUPER_ADMIN') => {
    const email = `${Date.now()}.${++counter}@${DOMAIN}`;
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
    const challengeToken = await challenge(email);
    const setup = await post('auth/admin/mfa/setup', { challengeToken });
    const key = (setup.body as { manualEntryKey: string }).manualEntryKey;
    const activated = await post('auth/admin/mfa/activate', {
      challengeToken,
      code: codeForKey(key, -1),
    }).expect(200);
    return { id, email, key, ...(activated.body as Login) };
  };
  const start = async (senior: { id: string; email: string; key: string }) => {
    const recoveryKey = await recovery.issueKey(
      senior.id,
      codeForKey(senior.key),
    );
    const pending = await recovery.begin(
      randomUUID(),
      senior.id,
      senior.email,
      recoveryKey!,
    );
    return pending!;
  };
  const cleanUp = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  beforeAll(async () => {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule, RecoveryModule],
    })
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication<INestApplication<App>>({
      logger: false,
    });
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    recovery = app.get(RecoveryService, { strict: false });
    passwordHash = await hashPassword(PASSWORD);
    await cleanUp();
  });
  afterEach(cleanUp);
  afterAll(() => app.close());

  it('replaces everything old, and only the new authenticator signs in', async () => {
    const senior = await enroll();
    const oldChallenge = await challenge(senior.email);
    await accounts(senior.accessToken).expect(200);
    await recovery.assertDatabaseOwner();
    expect(await recovery.authenticate(senior.email, PASSWORD)).toBe(senior.id);

    const pending = await start(senior);
    // Until the new authenticator is proven, nothing has changed.
    await accounts(senior.accessToken).expect(200);
    const key = pending.setup.manualEntryKey;
    const result = await recovery.complete(pending, codeForKey(key, -1));
    const codes = result?.recoveryCodes;

    expect(codes).toHaveLength(10);
    await accounts(senior.accessToken).expect(401);
    await post('auth/admin/mfa/verify', {
      challengeToken: oldChallenge,
      code: codeForKey(key),
    }).expect(401);
    expect((await verify(senior.email, codeForKey(senior.key))).status).toBe(
      401,
    );
    for (const [recoveryCode, status] of [
      [senior.recoveryCodes[0], 401],
      [codes![0], 200],
    ] as const) {
      await post('auth/admin/mfa/recover', {
        challengeToken: await challenge(senior.email),
        recoveryCode,
      }).expect(status);
    }
    const login = await verify(senior.email, codeForKey(key));
    expect(login.status).toBe(200);
    await accounts((login.body as Login).accessToken).expect(200);

    const records = await prisma.auditLog.findMany({
      where: {
        targetId: senior.id,
        action: {
          in: ['SENIOR_ADMIN_RECOVERY_STARTED', 'SENIOR_ADMIN_MFA_RECOVERED'],
        },
      },
      orderBy: { createdAt: 'asc' },
      select: { action: true, metadata: true },
    });
    expect(records).toEqual([
      {
        action: 'SENIOR_ADMIN_RECOVERY_STARTED',
        metadata: { caseId: pending.caseId },
      },
      {
        action: 'SENIOR_ADMIN_MFA_RECOVERED',
        metadata: {
          caseId: pending.caseId,
          sessionsRevoked: 1,
        },
      },
    ]);
  });

  it('issues a key only for a working authenticator, and spends it once', async () => {
    const senior = await enroll();
    expect(await recovery.issueKey(senior.id, '000000')).toBeNull();
    const first = await recovery.issueKey(senior.id, codeForKey(senior.key));
    const second = await recovery.issueKey(
      senior.id,
      codeForKey(senior.key, 1),
    );
    const begin = (key: string) =>
      recovery.begin(randomUUID(), senior.id, senior.email, key);

    expect(await begin(first!)).toBeNull();
    const runs = await Promise.all([begin(second!), begin(second!)]);
    const results = await Promise.allSettled(
      runs.map((pending) =>
        recovery.complete(pending!, codeForKey(pending!.setup.manualEntryKey)),
      ),
    );

    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(await begin(second!)).toBeNull();
    // Only a hash is stored, and it is not one that signs in.
    const { keyHash } = await prisma.adminRecoveryKey.findUniqueOrThrow({
      where: { userId: senior.id },
    });
    expect(keyHash).toMatch(/^[0-9a-f]{64}$/);
    await post('auth/admin/mfa/recover', {
      challengeToken: await challenge(senior.email),
      recoveryCode: second,
    }).expect(400);
  });

  it('refuses juniors, and has no HTTP route', async () => {
    const junior = await enroll('JUNIOR_SUPER_ADMIN');

    expect(await recovery.authenticate(junior.email, PASSWORD)).toBeNull();
    for (const path of ['admin/recover', 'auth/admin/recover', 'recovery']) {
      await post(path).expect(404);
    }
  });

  it('leaves no session of the old authenticator when a login races it', async () => {
    for (let round = 0; round < 5; round++) {
      const senior = await enroll();
      const tokens = await Promise.all(
        Array.from({ length: 3 }, () => challenge(senior.email)),
      );
      const pending = await start(senior);
      const newCode = codeForKey(pending.setup.manualEntryKey);

      const [result, ...logins] = await Promise.all([
        recovery.complete(pending, newCode),
        ...tokens.map((challengeToken) =>
          post('auth/admin/mfa/verify', {
            challengeToken,
            // One step on: issuing the key spent the current code.
            code: codeForKey(senior.key, 1),
          }),
        ),
      ]);

      expect(result?.recoveryCodes).toHaveLength(10);
      for (const { status, body } of logins) {
        expect([200, 401]).toContain(status);
        if (status === 200) {
          await accounts((body as Login).accessToken).expect(401);
        }
      }
      expect(
        await prisma.session.count({
          where: { userId: senior.id, revokedAt: null },
        }),
      ).toBe(0);
    }
  }, 60_000);
});
