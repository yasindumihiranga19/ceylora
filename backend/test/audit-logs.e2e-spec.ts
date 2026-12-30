import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { RetentionModule } from './../src/audit-retention/retention.module.js';
import { RetentionService } from './../src/audit-retention/retention.service.js';
import { AuditService } from './../src/audit/audit.service.js';
import { SessionService } from './../src/auth/session.service.js';
import { TokenService } from './../src/auth/token.service.js';
import type { Prisma, RoleName } from './../src/generated/prisma/client.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

/*
 * Needs the 20261230210000_audit_logs migration on the test database. Audit
 * records cannot be cleaned up, by design, so every test looks only at its
 * own ids.
 */

// Every user and invitation here uses this domain, so cleanup is precise.
const DOMAIN = 'audit-e2e.ceylora.test';

describe('Audit log (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let audit: AuditService;
  let retention: RetentionService;
  let seniorId: string;
  let seniorToken: string;
  let counter = 0;

  const newEmail = () => `${Date.now()}.${++counter}@${DOMAIN}`;
  const send = (method: 'get' | 'post', path: string, token = seniorToken) =>
    request(app.getHttpServer())
      [method](`/api/admin/${path}`)
      .set('Authorization', `Bearer ${token}`);
  const list = async (query: string) => {
    const { body } = await send('get', `audit-logs?${query}`).expect(200);
    return body as { items: { id: string }[]; nextCursor: string | null };
  };

  const createUser = (role: RoleName) =>
    prisma.user.create({
      data: {
        firstName: 'Audit',
        email: newEmail(),
        isEmailVerified: true,
        roles: { create: { role: { connect: { name: role } } } },
      },
    });
  async function tokenFor(userId: string) {
    const { sessionId } = await app.get(SessionService).create(userId, {});
    const { accessToken } = await app.get(TokenService).signAccessToken({
      sub: userId,
      sid: sessionId,
      role: 'CUSTOMER',
      mfa: true,
    });
    return accessToken;
  }
  const insert = (data: Partial<Prisma.AuditLogCreateInput> = {}) =>
    prisma.auditLog.create({
      data: {
        action: 'ADMIN_SESSIONS_REVOKED',
        targetType: 'USER',
        targetId: randomUUID(),
        result: 'SUCCESS',
        metadata: { sessionsRevoked: 1 },
        ...data,
      },
    });
  const monthsAgo = (months: number) => {
    const date = new Date();
    date.setUTCDate(1);
    date.setUTCMonth(date.getUTCMonth() - months);
    return date;
  };

  const cleanUp = async () => {
    const inDomain = { email: { endsWith: `@${DOMAIN}` } };
    await prisma.adminInvitation.deleteMany({ where: inDomain });
    await prisma.user.deleteMany({ where: inDomain });
  };

  beforeAll(async () => {
    const { AppModule } = await import('./../src/app.module.js');
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule, RetentionModule],
    })
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();
    app = moduleRef.createNestApplication<INestApplication<App>>();
    configureApp(app);
    await app.init();
    prisma = app.get(PrismaService);
    audit = app.get(AuditService, { strict: false });
    retention = app.get(RetentionService, { strict: false });
    await cleanUp();
    seniorId = (await createUser('SENIOR_SUPER_ADMIN')).id;
    seniorToken = await tokenFor(seniorId);
  });
  afterAll(async () => {
    await cleanUp();
    await app.close();
  });

  it('records an account change, readable by senior admins only', async () => {
    const junior = await createUser('JUNIOR_SUPER_ADMIN');
    const juniorToken = await tokenFor(junior.id);
    const customerToken = await tokenFor((await createUser('CUSTOMER')).id);
    await send('get', 'audit-logs', juniorToken).expect(403);
    await send('get', 'audit-logs', customerToken).expect(403);
    await send('post', `accounts/${junior.id}/deactivate`).expect(200);

    const { items } = await list(`targetType=USER&targetId=${junior.id}`);
    expect(items).toEqual([
      expect.objectContaining({
        actorUserId: seniorId,
        action: 'ADMIN_ACCOUNT_DEACTIVATED',
        metadata: { sessionsRevoked: 1 },
      }),
    ]);
    const denied = await list(`actorUserId=${junior.id}&result=DENIED`);
    expect(denied.items).toEqual([
      expect.objectContaining({ targetId: 'AuditLogsController.list' }),
    ]);
    await send('get', `audit-logs/${items[0].id}`).expect(200);
  });

  it('keeps records after their actor is deleted', async () => {
    const { id } = await createUser('JUNIOR_SUPER_ADMIN');
    const record = await insert({ actorUserId: id });
    await prisma.user.delete({ where: { id } });

    const { items } = await list(`actorUserId=${id}`);
    expect(items.map((i) => i.id)).toEqual([record.id]);
  });

  it('rolls the change back if its record cannot be saved', async () => {
    const junior = await createUser('JUNIOR_SUPER_ADMIN');
    const failure = vi
      .spyOn(audit, 'record')
      .mockRejectedValueOnce(new Error('audit down'));
    await send('post', `accounts/${junior.id}/deactivate`).expect(500);
    failure.mockRestore();

    const { isActive } = await prisma.user.findUniqueOrThrow({
      where: { id: junior.id },
    });
    expect(isActive).toBe(true);
  });

  it('leaves no record of a transaction that rolled back', async () => {
    const targetId = randomUUID();
    await prisma
      .$transaction(async (tx) => {
        await audit.record(tx, {
          action: 'ADMIN_ACCOUNT_ACTIVATED',
          actorUserId: seniorId,
          targetId,
          origin: {},
          metadata: {},
        });
        throw new Error('later failure');
      })
      .catch(() => undefined);

    expect(await prisma.auditLog.count({ where: { targetId } })).toBe(0);
  });

  it('records one real change when identical requests collide', async () => {
    const { id } = await createUser('JUNIOR_SUPER_ADMIN');
    await Promise.all(
      Array.from({ length: 6 }, () =>
        send('post', `accounts/${id}/deactivate`).expect(200),
      ),
    );

    const { items } = await list(`targetType=USER&targetId=${id}`);
    expect(items).toHaveLength(1);
  });

  it('saves every concurrent record, and pages through all of them once', async () => {
    const actorUserId = randomUUID();
    const targets = Array.from({ length: 40 }, () => randomUUID());
    await Promise.all(
      targets.map((targetId) =>
        audit.record(prisma, {
          action: 'ADMIN_SESSIONS_REVOKED',
          actorUserId,
          targetId,
          origin: {},
          metadata: { sessionsRevoked: 0 },
        }),
      ),
    );

    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const page = await list(
        `actorUserId=${actorUserId}&pageSize=7${cursor ? `&cursor=${cursor}` : ''}`,
      );
      seen.push(...page.items.map((i) => i.id));
      cursor = page.nextCursor;
    } while (cursor);
    expect(seen).toHaveLength(40);
    expect(new Set(seen).size).toBe(40);
  });

  describe('in the database itself', () => {
    const appendOnly = /append-only/;

    it('refuses to change or delete a record', async () => {
      const { id } = await insert();
      const where = { id };

      await expect(
        prisma.auditLog.update({ where, data: { result: 'DENIED' } }),
      ).rejects.toThrow(appendOnly);
      await expect(prisma.auditLog.delete({ where })).rejects.toThrow(
        appendOnly,
      );
      expect(await prisma.auditLog.count({ where })).toBe(1);
    });

    it('refuses to delete even an old record without the retention command', async () => {
      const { id } = await insert({ createdAt: monthsAgo(8) });

      await expect(prisma.auditLog.delete({ where: { id } })).rejects.toThrow(
        appendOnly,
      );
    });

    it('refuses to delete a recent record even as the retention command', async () => {
      const { id } = await insert({ createdAt: monthsAgo(4) });

      await expect(
        prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT set_config('ceylora.audit_retention', 'on', true)`;
          await tx.auditLog.delete({ where: { id } });
        }),
      ).rejects.toThrow(appendOnly);
    });

    it('refuses metadata that is not a small object', async () => {
      for (const metadata of [[1], 'text', { x: 'y'.repeat(5000) }]) {
        await expect(insert({ metadata })).rejects.toThrow(
          /audit_logs_metadata_chk/,
        );
      }
    });

    it('uses an index for each filter', async () => {
      const names = await prisma.$queryRaw<
        { indexname: string }[]
      >`SELECT indexname FROM pg_indexes WHERE tablename = 'audit_logs'`;
      expect(names).toHaveLength(5);
    });
  });

  it('purges only what is past retention, and records it', async () => {
    const old = await insert({ createdAt: monthsAgo(8) });
    const recent = await insert({ createdAt: monthsAgo(4) });
    const { cutoff, expired } = await retention.preview();
    expect(expired).toBeGreaterThan(0);

    expect(await retention.purge(cutoff)).toBe(expired);

    expect(await prisma.auditLog.count({ where: { id: old.id } })).toBe(0);
    expect(await prisma.auditLog.count({ where: { id: recent.id } })).toBe(1);
    const [record] = await prisma.auditLog.findMany({
      where: { action: 'AUDIT_LOGS_PURGED' },
      orderBy: { createdAt: 'desc' },
      take: 1,
    });
    expect(record.metadata).toEqual({
      olderThan: cutoff.toISOString(),
      deleted: expired,
    });
    // The permission ended with the transaction.
    await expect(
      prisma.auditLog.delete({ where: { id: recent.id } }),
    ).rejects.toThrow(/append-only/);
  });
});
