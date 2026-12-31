import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { randomBytes } from 'node:crypto';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { MfaSecretCipher } from './../src/admin-auth/mfa-secret-cipher.js';
import { configureApp } from './../src/app.setup.js';
import { hashPassword } from './../src/auth/password.js';
import { KeyRotationModule } from './../src/mfa-key-rotation/key-rotation.module.js';
import { KeyRotationService } from './../src/mfa-key-rotation/key-rotation.service.js';
import { PrismaService } from './../src/prisma/prisma.service.js';
import { codeForKey } from './support/authenticator.js';

/*
 * A whole rotation against the real database and login. Uses throwaway keys:
 * the key in .env.test is neither read nor changed.
 */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'rotation-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';
const KEY_1 = randomBytes(32).toString('base64');
const KEY_2 = randomBytes(32).toString('base64');

describe('MFA key rotation (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let rotation: KeyRotationService;
  let passwordHash: string;
  let counter = 0;

  /** Restarts the application, as a deployment with other settings would. */
  const start = async (active: number, first?: string, others = '') => {
    if (app) await app.close();
    vi.stubEnv('MFA_ENCRYPTION_KEY', first);
    vi.stubEnv('MFA_ENCRYPTION_KEYS', others);
    vi.stubEnv('MFA_ENCRYPTION_ACTIVE_VERSION', String(active));
    // The environment is validated when the module is first imported.
    vi.resetModules();
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule, KeyRotationModule],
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
    rotation = app.get(KeyRotationService, { strict: false });
  };
  const post = (path: string, body: object) =>
    request(app.getHttpServer()).post(`/api/auth/admin/${path}`).send(body);
  const inDomain = { email: { endsWith: `@${DOMAIN}` } };
  const cleanUp = () => prisma.user.deleteMany({ where: inDomain });
  const versionOf = async (email: string) => {
    const { adminMfa } = await prisma.user.findUniqueOrThrow({
      where: { email },
      select: { adminMfa: { select: { secretEncrypted: true } } },
    });
    return adminMfa?.secretEncrypted.split('.')[0];
  };

  const createAdmin = async () => {
    const email = `${Date.now()}.${++counter}@${DOMAIN}`;
    const { id } = await prisma.user.create({
      data: {
        firstName: 'Test',
        email,
        isEmailVerified: true,
        roles: {
          create: { role: { connect: { name: 'JUNIOR_SUPER_ADMIN' } } },
        },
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
    return email;
  };
  const challenge = async (email: string) => {
    const { body } = await post('login', { email, password: PASSWORD });
    return (body as { challengeToken: string }).challengeToken;
  };
  const enroll = async () => {
    const email = await createAdmin();
    const challengeToken = await challenge(email);
    const setup = await post('mfa/setup', { challengeToken }).expect(200);
    const key = (setup.body as { manualEntryKey: string }).manualEntryKey;
    const { body } = await post('mfa/activate', {
      challengeToken,
      code: codeForKey(key, -1),
    }).expect(200);
    const { recoveryCodes } = body as { recoveryCodes: string[] };
    return { email, key, recoveryCodes };
  };

  beforeAll(async () => {
    // No .env file here: an unset key must be missing, not read from there.
    vi.spyOn(process, 'cwd').mockReturnValue(import.meta.dirname);
    passwordHash = await hashPassword(PASSWORD);
    await start(1, KEY_1);
    await cleanUp();
    // Other records could not be read with this test's keys.
    expect(await rotation.inspect()).toMatchObject({ byVersion: {} });
  });
  // The clock stands still in the middle of a 30-second TOTP step, so a code
  // cannot change or leave the accepted window while a test runs.
  beforeEach(() => {
    vi.useFakeTimers({
      toFake: ['Date'],
      now: Math.floor(Date.now() / 30_000) * 30_000 + 15_000,
    });
  });
  afterEach(async () => {
    await cleanUp();
    vi.useRealTimers();
  });
  afterAll(async () => {
    await app.close();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('keeps every login working through a whole rotation', async () => {
    const asha = await enroll();
    const nimal = await enroll();
    expect(await versionOf(asha.email)).toBe('v1');

    // Step 1: every server learns the new key. Step 2: it becomes active.
    await start(1, KEY_1, `2:${KEY_2}`);
    await start(2, KEY_1, `2:${KEY_2}`);
    const verified = await post('mfa/verify', {
      challengeToken: await challenge(asha.email),
      code: codeForKey(asha.key),
    });
    expect(verified.status).toBe(200);
    const later = await enroll();
    expect(await versionOf(later.email)).toBe('v2');

    // Step 3: re-encrypt.
    expect(await rotation.inspect()).toMatchObject({
      byVersion: { v1: 2, v2: 1 },
      outdated: 2,
      unreadable: [],
    });
    expect(await rotation.rotate()).toBe(2);
    expect(await rotation.inspect()).toMatchObject({
      byVersion: { v2: 3 },
      outdated: 0,
      unreadable: [],
    });

    // Step 4: the old key is removed.
    await start(2, undefined, `2:${KEY_2}`);
    const code = codeForKey(nimal.key);
    await post('mfa/verify', {
      challengeToken: await challenge(nimal.email),
      code,
    }).expect(200);
    // Replay protection and recovery codes survive too. The same code is sent
    // again, not recalculated, and one step later: still inside the window, so
    // only replay protection can refuse it.
    vi.setSystemTime(Date.now() + 30_000);
    await post('mfa/verify', {
      challengeToken: await challenge(nimal.email),
      code,
    }).expect(401);
    await post('mfa/recover', {
      challengeToken: await challenge(nimal.email),
      recoveryCode: nimal.recoveryCodes[0],
    }).expect(200);
  }, 60_000);

  it('does not start without a key that records still need', async () => {
    await start(1, KEY_1, `2:${KEY_2}`);
    await enroll();
    const { email } = await enroll();

    await expect(start(2, undefined, `2:${KEY_2}`)).rejects.toThrow(
      'encryption keys that are not configured: v1',
    );

    // Putting the key back is enough: nothing was lost.
    await start(1, KEY_1);
    expect(await versionOf(email)).toBe('v1');
    expect((await rotation.inspect()).unreadable).toEqual([]);
  }, 60_000);

  it('does not start with a wrong key', async () => {
    await start(1, KEY_1);
    const { email } = await enroll();

    await expect(start(1, KEY_2)).rejects.toThrow(
      'decrypt none of their stored secrets: v1',
    );

    await start(1, KEY_1);
    expect(await versionOf(email)).toBe('v1');
    expect((await rotation.inspect()).unreadable).toEqual([]);
  }, 60_000);

  it('refuses only the login of a damaged record, without details', async () => {
    await start(1, KEY_1);
    const healthy = await enroll();
    const { email, key } = await enroll();
    // Another account's value: bound to its user, so it does not decrypt.
    const copied = await prisma.user.findUniqueOrThrow({
      where: { email: healthy.email },
      select: { adminMfa: { select: { secretEncrypted: true } } },
    });
    await prisma.adminMfa.updateMany({
      where: { user: { email } },
      data: { secretEncrypted: copied.adminMfa!.secretEncrypted },
    });
    await start(1, KEY_1);

    const response = await post('mfa/verify', {
      challengeToken: await challenge(email),
      code: codeForKey(key),
    });

    expect(response.status).toBe(500);
    expect(response.body).toEqual({
      statusCode: 500,
      message: 'Internal server error',
    });
    expect((await rotation.inspect()).unreadable).toHaveLength(1);
    await post('mfa/verify', {
      challengeToken: await challenge(healthy.email),
      code: codeForKey(healthy.key),
    }).expect(200);
  }, 60_000);

  it('loses no secret when a rotation runs beside new enrollments', async () => {
    await start(1, KEY_1, `2:${KEY_2}`);
    const emails = await Promise.all(Array.from({ length: 6 }, createAdmin));
    const tokens = await Promise.all(emails.map(challenge));
    const setup = (challengeToken: string) =>
      post('mfa/setup', { challengeToken }).expect(200);
    await Promise.all(tokens.map(setup));
    await start(2, KEY_1, `2:${KEY_2}`);

    const [, ...setups] = await Promise.all([
      rotation.rotate(),
      ...tokens.map(setup),
    ]);

    // Each admin holds the newest secret, whichever write came last.
    const activations = await Promise.all(
      setups.map((response, i) =>
        post('mfa/activate', {
          challengeToken: tokens[i],
          code: codeForKey(
            (response.body as { manualEntryKey: string }).manualEntryKey,
          ),
        }),
      ),
    );
    expect(activations.map((r) => r.status)).toEqual(Array(6).fill(200));
    await rotation.rotate();
    expect(await rotation.inspect()).toMatchObject({
      byVersion: { v2: 6 },
      unreadable: [],
    });
    expect(app.get(MfaSecretCipher, { strict: false }).activeVersion).toBe(
      'v2',
    );
  }, 60_000);
});
