import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { PrismaPg } from '@prisma/adapter-pg';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { RecoveryModule } from './../src/admin-recovery/recovery.module.js';
import { RecoveryService } from './../src/admin-recovery/recovery.service.js';
import { hashPassword } from './../src/auth/password.js';
import {
  PrismaClient,
  type RoleName,
} from './../src/generated/prisma/client.js';
import {
  type AdminInvitationMessage,
  type EmailVerificationMessage,
  Mailer,
  type PasswordResetMessage,
} from './../src/mail/mailer.js';
import { StartupChecks } from './../src/startup/startup-checks.js';
import { codeForKey } from './support/authenticator.js';
import { readStatements } from './support/sql-script.js';

/*
 * Runs the application as the restricted role from database/, on the test
 * database. An administrator must first create the role once:
 * test/support/create-test-runtime-role.sql. Without it, these tests are
 * skipped, and the separation is NOT verified. They also need the
 * 20261230220000_admin_recovery_keys migration.
 */

const ROLE = 'ceylora_test_runtime';
// Every user and invitation here uses this domain, so cleanup is precise.
const DOMAIN = 'roles-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';

const ownerUrl = process.env.DATABASE_URL!;
const runtimeUrl = new URL(ownerUrl);
// The session starts as the restricted role, as if it had logged in with it.
runtimeUrl.searchParams.set('options', `-c role=${ROLE}`);

const connect = (connectionString: string) =>
  new PrismaClient({ adapter: new PrismaPg({ connectionString }) });
const owner = connect(ownerUrl);
const [{ usable }] = await owner.$queryRaw<{ usable: boolean }[]>`
  SELECT EXISTS (
    SELECT FROM pg_roles WHERE rolname = ${ROLE} AND pg_has_role(oid, 'SET')
  ) AS usable`;
if (!usable) {
  console.warn(
    `SKIPPED: role ${ROLE} does not exist, so database permissions are NOT verified. See test/support/create-test-runtime-role.sql`,
  );
}

const verifications: EmailVerificationMessage[] = [];
const invitations: AdminInvitationMessage[] = [];
const resets: PasswordResetMessage[] = [];
const notices: string[] = [];
const mailer: Mailer = {
  delivers: true,
  sendAdminSignInLink: () => Promise.resolve(),
  sendRegistrationNotice: (message) => {
    notices.push(message.to);
    return Promise.resolve();
  },
  sendEmailVerification: (message) => {
    verifications.push(message);
    return Promise.resolve();
  },
  sendAdminInvitation: (message) => {
    invitations.push(message);
    return Promise.resolve();
  },
  sendPasswordChanged: () => Promise.resolve(),
  sendPasswordReset: (message) => {
    resets.push(message);
    return Promise.resolve();
  },
};
const tokenIn = (url: string) => new URL(url).hash.replace('#token=', '');

afterAll(() => owner.$disconnect());

/** Runs the application's startup checks with this connection. */
const startIn = (environment: string, client: PrismaClient) => {
  type Dependencies = ConstructorParameters<typeof StartupChecks>;
  return new StartupChecks(
    client as unknown as Dependencies[0],
    { versions: ['v1'] } as unknown as Dependencies[1],
    new ConfigService({ NODE_ENV: environment }) as Dependencies[2],
  ).onApplicationBootstrap();
};

describe('Database owner (e2e)', () => {
  it('cannot be used by the application in production', async () => {
    await expect(startIn('production', owner)).rejects.toThrow(
      'can alter audit records',
    );
    await startIn('development', owner);
  });

  it('fails the deployment check', async () => {
    const [check] = readStatements('03-verify-runtime.sql', ROLE);
    await expect(owner.$executeRawUnsafe(check)).rejects.toThrow(
      /Not separated: .*can UPDATE audit records/,
    );
  });
});

describe.skipIf(!usable)('Runtime database role (e2e)', () => {
  let runtime: PrismaClient;
  let app: INestApplication<App>;
  let counter = 0;

  const newEmail = () => `${Date.now()}.${++counter}@${DOMAIN}`;
  const inDomain = { email: { endsWith: `@${DOMAIN}` } };
  const cleanUp = async () => {
    await owner.adminInvitation.deleteMany({ where: inDomain });
    await owner.user.deleteMany({ where: inDomain });
  };
  const post = (path: string, body: object = {}, token = '') =>
    request(app.getHttpServer())
      .post(`/api/${path}`)
      .set('Authorization', `Bearer ${token}`)
      .send(body);

  beforeAll(async () => {
    await owner.$transaction(async (tx) => {
      for (const sql of readStatements('02-grant-runtime.sql', ROLE)) {
        await tx.$executeRawUnsafe(sql);
      }
    });
    runtime = connect(runtimeUrl.href);
    vi.stubEnv('DATABASE_URL', runtimeUrl.href);
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule, RecoveryModule],
    })
      .overrideProvider(Mailer)
      .useValue(mailer)
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication<INestApplication<App>>({
      logger: false,
    });
    configureApp(app);
    await app.init();
    await cleanUp();
  });
  afterAll(async () => {
    await cleanUp();
    await app.close();
    await runtime.$disconnect();
    // Leaves the role as it was: without any permission.
    await owner.$executeRawUnsafe(
      `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ${ROLE}`,
    );
    await owner.$executeRawUnsafe(`REVOKE ALL ON SCHEMA public FROM ${ROLE}`);
    vi.unstubAllEnvs();
  });

  it('is really the restricted role', async () => {
    const [row] = await runtime.$queryRaw<{ name: string }[]>`
      SELECT current_user::text AS name`;
    expect(row.name).toBe(ROLE);
  });

  it('passes the deployment check', async () => {
    const [check] = readStatements('03-verify-runtime.sql', ROLE);
    await runtime.$executeRawUnsafe(check);
  });

  it('fails the deployment check without access to reset tokens', async () => {
    const [check] = readStatements('03-verify-runtime.sql', ROLE);
    // The failure also undoes the REVOKE.
    const attempt = owner.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(
        `REVOKE INSERT ON password_reset_tokens FROM ${ROLE}`,
      );
      await tx.$executeRawUnsafe(`SET LOCAL ROLE ${ROLE}`);
      await tx.$executeRawUnsafe(check);
    });

    await expect(attempt).rejects.toThrow(
      'Not separated: the role cannot INSERT password reset tokens',
    );
  });

  // Each would be harmless even if allowed: no row matches, or it is undone.
  it.each([
    'UPDATE audit_logs SET action = action WHERE false',
    'DELETE FROM audit_logs WHERE false',
    'TRUNCATE audit_logs',
    'ALTER TABLE audit_logs DISABLE TRIGGER ALL',
    'ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only_row',
    'DROP TRIGGER audit_logs_append_only_row ON audit_logs',
    'CREATE TRIGGER skip BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only()',
    `ALTER TABLE audit_logs OWNER TO ${ROLE}`,
    'ALTER TABLE audit_logs RENAME TO other',
    'DROP TABLE audit_logs',
    'ALTER TRIGGER audit_logs_append_only_row ON audit_logs RENAME TO other',
    'CREATE RULE skip AS ON INSERT TO audit_logs DO INSTEAD NOTHING',
    'ALTER FUNCTION audit_logs_append_only() RENAME TO other',
    `ALTER FUNCTION audit_logs_append_only() OWNER TO ${ROLE}`,
    'CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$',
    'DROP FUNCTION audit_logs_append_only() CASCADE',
    'SET LOCAL session_replication_role = replica',
    'CREATE TABLE extra (id int)',
    'UPDATE user_roles SET role_id = role_id WHERE false',
    'DELETE FROM user_roles WHERE false',
    'UPDATE roles SET name = name WHERE false',
    'DELETE FROM users WHERE false',
    'DELETE FROM admin_mfa WHERE false',
    'SELECT * FROM _prisma_migrations LIMIT 1',
    'DELETE FROM password_reset_tokens WHERE false',
    'TRUNCATE password_reset_tokens',
    'SELECT * FROM admin_recovery_keys LIMIT 1',
    'DELETE FROM admin_recovery_keys WHERE false',
  ])('refuses: %s', async (sql) => {
    const attempt = runtime.$transaction(async (tx) => {
      // The retention opt-in must not help either.
      await tx.$queryRaw`SELECT set_config('ceylora.audit_retention', 'on', true)`;
      await tx.$executeRawUnsafe(sql);
      throw new Error('it was allowed (and rolled back)');
    });

    await expect(attempt).rejects.toThrow(
      // Not the trigger's own refusal: the role must not get that far.
      /permission denied|must be owner/,
    );
  });

  it('cannot give itself more rights', async () => {
    const [{ updatable }] = await runtime.$transaction(async (tx) => {
      // PostgreSQL only warns here, so the result is what counts.
      await tx.$executeRawUnsafe(`GRANT UPDATE ON audit_logs TO ${ROLE}`);
      return tx.$queryRaw<{ updatable: boolean }[]>`
        SELECT has_table_privilege('audit_logs', 'UPDATE') AS updatable`;
    });
    expect(updatable).toBe(false);
  });

  it('gets no access to a table that a migration adds', async () => {
    const [{ automatic }] = await owner.$queryRaw<{ automatic: number }[]>`
      SELECT count(*)::int AS automatic
      FROM pg_default_acl, aclexplode(defaclacl) AS granted
      WHERE granted.grantee = ${ROLE}::regrole`;
    expect(automatic).toBe(0);
  });

  it('lets the application start in production', async () => {
    await startIn('production', runtime);
  });

  it('cannot run the emergency recovery', async () => {
    await expect(
      app.get(RecoveryService, { strict: false }).assertDatabaseOwner(),
    ).rejects.toThrow('database owner');
  });

  it('supports everything a customer does', async () => {
    const email = newEmail();
    const credentials = { email, password: PASSWORD };
    const register = () =>
      post('auth/register', { firstName: 'Test', email }).expect(202);
    await register();
    await vi.waitFor(() => expect(verifications.at(-1)?.to).toBe(email));
    await post('auth/verify-email', {
      token: tokenIn(verifications.at(-1)!.verificationUrl),
      password: PASSWORD,
    }).expect(200);
    await post('auth/resend-verification', { email }).expect(202);
    await register();
    await vi.waitFor(() => expect(notices).toContain(email));

    const cookieOf = (response: request.Response) =>
      response.headers['set-cookie'][0].split(';')[0];
    const login = await post('auth/login', credentials).expect(200);
    const refreshed = await post('auth/refresh')
      .set('Cookie', cookieOf(login))
      .expect(200);
    await post('auth/logout').set('Cookie', cookieOf(refreshed)).expect(204);

    await post('auth/forgot-password', { email }).expect(202);
    await vi.waitFor(() => expect(resets.at(-1)?.to).toBe(email));
    const changed = 'Cardamom#2026';
    await post('auth/reset-password', {
      token: tokenIn(resets.at(-1)!.resetUrl),
      password: changed,
    }).expect(200);
    const again = await post('auth/login', { email, password: changed });
    const { accessToken } = again.body as { accessToken: string };
    await request(app.getHttpServer())
      .patch('/api/customers/me')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ lastName: 'Perera' })
      .expect(200);
    await post(
      'customers/me/password',
      { currentPassword: changed, newPassword: PASSWORD },
      accessToken,
    ).expect(204);
  });

  it('supports everything admins do, with audit records', async () => {
    const passwordHash = await hashPassword(PASSWORD);
    const email = newEmail();
    const role: RoleName = 'SENIOR_SUPER_ADMIN';
    const senior = await owner.user.create({
      data: {
        firstName: 'Test',
        email,
        isEmailVerified: true,
        roles: { create: { role: { connect: { name: role } } } },
      },
    });
    await owner.authAccount.create({
      data: {
        userId: senior.id,
        provider: 'EMAIL',
        providerAccountId: senior.id,
        passwordHash,
      },
    });
    const challenge = async (address: string) => {
      const { body } = await post('auth/admin/login', {
        email: address,
        password: PASSWORD,
      }).expect(200);
      return (body as { challengeToken: string }).challengeToken;
    };

    // First login, then one with a recovery code and one with the app.
    const challengeToken = await challenge(email);
    const setup = await post('auth/admin/mfa/setup', { challengeToken });
    const { manualEntryKey } = setup.body as { manualEntryKey: string };
    const activated = await post('auth/admin/mfa/activate', {
      challengeToken,
      code: codeForKey(manualEntryKey, -1),
    }).expect(200);
    const { accessToken: token, recoveryCodes } = activated.body as {
      accessToken: string;
      recoveryCodes: string[];
    };
    await post('auth/admin/mfa/recover', {
      challengeToken: await challenge(email),
      recoveryCode: recoveryCodes[0],
    }).expect(200);
    await post('auth/admin/mfa/verify', {
      challengeToken: await challenge(email),
      code: codeForKey(manualEntryKey),
    }).expect(200);
    await post(
      'auth/admin/mfa/recovery-codes',
      { code: codeForKey(manualEntryKey, 1) },
      token,
    ).expect(200);

    // Invitations: resent, accepted, revoked.
    const invite = async () => {
      const { body } = await post(
        'admin/invitations',
        { email: newEmail() },
        token,
      ).expect(201);
      return (body as { invitation: { id: string } }).invitation.id;
    };
    await post(`admin/invitations/${await invite()}/revoke`, {}, token).expect(
      200,
    );
    await post(`admin/invitations/${await invite()}/resend`, {}, token).expect(
      200,
    );
    const step = (name: string, body: object) =>
      post(`auth/admin/invitations/${name}`, {
        token: tokenIn(invitations.at(-1)!.acceptanceUrl),
        ...body,
      }).expect(200);
    await step('validate', {});
    const accept = { firstName: 'Nimal', password: PASSWORD };
    await step('accept', accept);
    const accepted = await step('accept', accept);
    const joined = await step('activate', {
      code: codeForKey(
        (accepted.body as { manualEntryKey: string }).manualEntryKey,
      ),
    });
    const junior = joined.body as {
      accessToken: string;
      user: { id: string };
    };

    // Accounts, and a refusal that is recorded too.
    await post('admin/invitations', {}, junior.accessToken).expect(403);
    for (const action of ['revoke-sessions', 'deactivate', 'activate']) {
      await post(
        `admin/accounts/${junior.user.id}/${action}`,
        {},
        token,
      ).expect(200);
    }
    const customer = await owner.user.create({
      data: {
        firstName: 'Test',
        email: newEmail(),
        roles: { create: { role: { connect: { name: 'CUSTOMER' } } } },
      },
    });
    for (const action of ['revoke-sessions', 'deactivate', 'activate']) {
      await post(`admin/customers/${customer.id}/${action}`, {}, token).expect(
        200,
      );
    }
    for (const path of [
      'accounts',
      'invitations',
      'audit-logs',
      'customers',
      `customers/${customer.id}`,
    ]) {
      await request(app.getHttpServer())
        .get(`/api/admin/${path}`)
        .set('Authorization', `Bearer ${token}`)
        .expect(200);
    }

    const recorded = await owner.auditLog.findMany({
      where: { actorUserId: { in: [senior.id, junior.user.id] } },
      select: { action: true },
      distinct: ['action'],
    });
    expect(recorded.map((r) => r.action).toSorted()).toEqual([
      'ADMIN_ACCOUNT_ACTIVATED',
      'ADMIN_ACCOUNT_DEACTIVATED',
      'ADMIN_INVITATION_ACCEPTED',
      'ADMIN_INVITATION_CREATED',
      'ADMIN_INVITATION_RESENT',
      'ADMIN_INVITATION_REVOKED',
      'ADMIN_MFA_ACTIVATED',
      'ADMIN_RECOVERY_CODES_REGENERATED',
      'ADMIN_RECOVERY_CODE_USED',
      'ADMIN_SESSIONS_REVOKED',
      'AUTHORIZATION_DENIED',
      'CUSTOMER_ACCOUNT_ACTIVATED',
      'CUSTOMER_ACCOUNT_DEACTIVATED',
      'CUSTOMER_DETAILS_VIEWED',
      'CUSTOMER_SESSIONS_REVOKED',
    ]);
  });
});
