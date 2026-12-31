import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { argon2id, hash } from 'argon2';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { totpCode, totpStepAt } from './../src/admin-auth/totp.js';
import { configureApp } from './../src/app.setup.js';
import { SessionService } from './../src/auth/session.service.js';
import { TokenService } from './../src/auth/token.service.js';
import type { RoleName } from './../src/generated/prisma/client.js';
import { type AdminInvitationMessage, Mailer } from './../src/mail/mailer.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

/*
 * Needs the 20261230180000_admin_invitations migration on the test database.
 * Covers what the in-memory flow tests cannot: real constraints, rollback and
 * row locks.
 */

// Every user and invitation here uses this domain, so cleanup is precise.
const DOMAIN = 'admin-mgmt-e2e.ceylora.test';
const PASSWORD = 'Cinnamon#2026';

const sent: AdminInvitationMessage[] = [];
const capturingMailer: Mailer = {
  delivers: true,
  sendRegistrationNotice: () => Promise.resolve(),
  sendAdminSignInLink: () => Promise.resolve(),
  sendEmailVerification: () => Promise.resolve(),
  sendPasswordReset: () => Promise.resolve(),
  sendPasswordChanged: () => Promise.resolve(),
  sendAdminInvitation: (message) => {
    sent.push(message);
    return Promise.resolve();
  },
};
const lastToken = () =>
  new URL(sent.at(-1)!.acceptanceUrl).hash.replace('#token=', '');

const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

describe('Admin management (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let passwordHash: string;
  let seniorId: string;
  let seniorToken: string;
  let counter = 0;

  const newEmail = () => `${Date.now()}.${++counter}@${DOMAIN}`;
  const post = (path: string, body: object = {}, token = seniorToken) =>
    request(app.getHttpServer())
      .post(`/api/${path}`)
      .set('Authorization', `Bearer ${token}`)
      .send(body);
  const step = (name: string, body: object) =>
    request(app.getHttpServer())
      .post(`/api/auth/admin/invitations/${name}`)
      .send(body);
  const statuses = (responses: request.Response[]) =>
    responses.map((r) => r.status).sort((a, b) => a - b);

  async function createUser(role: RoleName, email = newEmail()) {
    const user = await prisma.user.create({
      data: {
        firstName: 'Admin',
        email,
        isEmailVerified: true,
        roles: { create: { role: { connect: { name: role } } } },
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
    return user;
  }

  async function mfaToken(userId: string) {
    const { sessionId } = await app.get(SessionService).create(userId, {});
    const { accessToken } = await app.get(TokenService).signAccessToken({
      sub: userId,
      sid: sessionId,
      role: 'JUNIOR_SUPER_ADMIN',
      mfa: true,
    });
    return accessToken;
  }

  async function invited() {
    const email = newEmail();
    const { body } = await post('admin/invitations', { email }).expect(201);
    const { id } = (body as { invitation: { id: string } }).invitation;
    return { id, email, token: lastToken() };
  }

  async function readyToActivate() {
    const invitation = await invited();
    const { token } = invitation;
    const { body } = await step('accept', {
      token,
      firstName: 'Nimal',
      password: PASSWORD,
    }).expect(200);
    const secret = decodeBase32(
      (body as { manualEntryKey: string }).manualEntryKey,
    );
    const code = () => totpCode(secret, totpStepAt(new Date()));
    return { ...invitation, code };
  }

  const cleanUp = async () => {
    const inDomain = { email: { endsWith: `@${DOMAIN}` } };
    await prisma.adminInvitation.deleteMany({ where: inDomain });
    await prisma.user.deleteMany({ where: inDomain });
  };

  beforeAll(async () => {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(Mailer)
      .useValue(capturingMailer)
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication<INestApplication<App>>();
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    passwordHash = await hash(PASSWORD, { type: argon2id });
    await cleanUp();
    seniorId = (await createUser('SENIOR_SUPER_ADMIN')).id;
    seniorToken = await mfaToken(seniorId);
  });

  afterAll(async () => {
    await cleanUp();
    await app.close();
  });

  it('invites, enrolls, activates, deactivates and reactivates', async () => {
    const { id, email, token, code } = await readyToActivate();
    expect(await prisma.user.count({ where: { email } })).toBe(0);

    const { body } = await step('activate', { token, code: code() }).expect(
      200,
    );
    const { accessToken, user } = body as {
      accessToken: string;
      user: { id: string; role: string };
    };
    expect(user.role).toBe('JUNIOR_SUPER_ADMIN');
    const stored = await prisma.adminInvitation.findUniqueOrThrow({
      where: { id },
      include: { enrollment: true },
    });
    expect(stored).toMatchObject({ status: 'ACCEPTED', enrollment: null });
    expect(stored.acceptedAt).not.toBeNull();

    await post('admin/invitations', { email: newEmail() }, accessToken).expect(
      403,
    );
    const off = await post(`admin/accounts/${user.id}/deactivate`).expect(200);
    expect(off.body).toMatchObject({ isActive: false, activeSessions: 0 });
    await post(`admin/accounts/${user.id}/activate`).expect(200);
    // The old session stays dead.
    await post('admin/invitations', {}, accessToken).expect(401);
  });

  it('lists invitations and accounts', async () => {
    const { id } = await invited();
    const get = (path: string) =>
      request(app.getHttpServer())
        .get(`/api/admin/${path}`)
        .set('Authorization', `Bearer ${seniorToken}`)
        .expect(200);

    const pending = await get('invitations?status=PENDING&pageSize=100');
    expect(JSON.stringify(pending.body)).toContain(id);
    const expired = await get('invitations?status=EXPIRED&pageSize=100');
    expect(JSON.stringify(expired.body)).not.toContain(id);
    const accounts = await get('accounts?pageSize=100');
    expect(JSON.stringify(accounts.body)).toContain(seniorId);
    await get(`accounts/${seniorId}`);
  });

  it('creates one pending invitation under real concurrency', async () => {
    const email = newEmail();

    const responses = await Promise.all(
      Array.from({ length: 5 }, () => post('admin/invitations', { email })),
    );

    expect(statuses(responses)).toEqual([201, 409, 409, 409, 409]);
    expect(await prisma.adminInvitation.count({ where: { email } })).toBe(1);
  });

  it('activates once under real concurrency', async () => {
    const { email, token, code } = await readyToActivate();
    const body = { token, code: code() };

    const responses = await Promise.all(
      Array.from({ length: 4 }, () => step('activate', body)),
    );

    expect(statuses(responses)).toEqual([200, 400, 400, 400]);
    expect(await prisma.user.count({ where: { email } })).toBe(1);
  });

  it('gives a race of resend, revoke and activate one consistent result', async () => {
    for (let round = 0; round < 5; round++) {
      const { id, email, token, code } = await readyToActivate();
      const [activated, resent, revoked] = await Promise.all([
        step('activate', { token, code: code() }),
        post(`admin/invitations/${id}/resend`),
        post(`admin/invitations/${id}/revoke`),
      ]);

      const { status } = await prisma.adminInvitation.findUniqueOrThrow({
        where: { id },
      });
      const accounts = await prisma.user.count({ where: { email } });
      expect(accounts).toBe(activated.status === 200 ? 1 : 0);
      if (activated.status === 200) {
        expect([resent.status, revoked.status, status]).toEqual([
          409,
          409,
          'ACCEPTED',
        ]);
      } else {
        // Resend then revoke may both succeed; revoked always wins the end.
        expect([revoked.status, status]).toEqual([200, 'REVOKED']);
      }
    }
  });

  it('sends one live link when resends collide', async () => {
    const { id } = await invited();
    const before = sent.length;

    const responses = await Promise.all(
      Array.from({ length: 4 }, () => post(`admin/invitations/${id}/resend`)),
    );

    const succeeded = responses.filter((r) => r.status === 200).length;
    expect(succeeded).toBeGreaterThan(0);
    expect(sent.length - before).toBe(succeeded);
    const live = await Promise.all(
      sent
        .slice(before)
        .map((m) =>
          step('validate', { token: m.acceptanceUrl.split('#token=')[1] }),
        ),
    );
    expect(live.filter((r) => r.status === 200)).toHaveLength(1);
  });

  it('rolls back a wrong code and never converts a customer', async () => {
    const { id, email, token, code } = await readyToActivate();
    const right = code();
    await step('activate', {
      token,
      code: right === '000000' ? '000001' : '000000',
    }).expect(401);
    expect(await prisma.user.count({ where: { email } })).toBe(0);

    const customer = await createUser('CUSTOMER', email);
    await step('activate', { token, code: code() }).expect(409);

    const stored = await prisma.user.findUniqueOrThrow({
      where: { email },
      include: { roles: { include: { role: true } }, adminMfa: true },
    });
    expect(stored.id).toBe(customer.id);
    expect(stored.roles.map((r) => r.role.name)).toEqual(['CUSTOMER']);
    expect(stored.adminMfa).toBeNull();
    const { status } = await prisma.adminInvitation.findUniqueOrThrow({
      where: { id },
    });
    expect(status).toBe('PENDING');
  });

  it('enforces the constraints in the database itself', async () => {
    const data = (overrides: object) => ({
      email: newEmail(),
      tokenHash: `${Date.now()}.${++counter}`,
      invitedById: seniorId,
      expiresAt: new Date(),
      ...overrides,
    });
    const email = newEmail();
    await prisma.adminInvitation.create({ data: data({ email }) });

    for (const invalid of [
      { email },
      { email: ` Upper@${DOMAIN}` },
      { status: 'ACCEPTED' },
      { revokedAt: new Date() },
    ]) {
      await expect(
        prisma.adminInvitation.create({ data: data(invalid) }),
      ).rejects.toThrow();
    }
    await prisma.adminInvitation.create({
      data: data({ email, status: 'EXPIRED' }),
    });
  });

  it('protects senior admins, even from each other at once', async () => {
    const other = await createUser('SENIOR_SUPER_ADMIN');
    const otherToken = await mfaToken(other.id);

    const responses = await Promise.all([
      post(`admin/accounts/${other.id}/deactivate`),
      post(`admin/accounts/${seniorId}/deactivate`, {}, otherToken),
      post(`admin/accounts/${seniorId}/deactivate`),
    ]);

    expect(statuses(responses)).toEqual([403, 403, 403]);
  });
});
