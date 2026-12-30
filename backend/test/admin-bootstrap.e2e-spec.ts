import type { INestApplicationContext } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { BootstrapModule } from './../src/admin-bootstrap/bootstrap.module.js';
import {
  BootstrapService,
  type PendingSeniorAdmin,
} from './../src/admin-bootstrap/bootstrap.service.js';
import { totpCode, totpStepAt } from './../src/admin-auth/totp.js';
import { PrismaService } from './../src/prisma/prisma.service.js';

/* What the in-memory tests cannot show: real storage, rollback and the lock. */

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'bootstrap-e2e.ceylora.test';

const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};
const codeFor = ({ setup }: PendingSeniorAdmin) =>
  totpCode(decodeBase32(setup.manualEntryKey), totpStepAt(new Date()));

describe('First Senior Admin (e2e)', () => {
  let context: INestApplicationContext;
  let prisma: PrismaService;
  let service: BootstrapService;
  let counter = 0;

  const inDomain = { email: { endsWith: `@${DOMAIN}` } };
  const cleanUp = () => prisma.user.deleteMany({ where: inDomain });
  const prepare = () =>
    service.prepare({
      firstName: 'Asha',
      email: `${Date.now()}.${++counter}@${DOMAIN}`,
      password: 'Cinnamon#2026',
    });

  beforeAll(async () => {
    context = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({ isGlobal: true, ignoreEnvFile: true }),
        BootstrapModule,
      ],
    }).compile();
    await context.init();
    prisma = context.get(PrismaService);
    service = context.get(BootstrapService);
    await cleanUp();
    // Fails here, clearly, if another suite left a senior admin behind.
    await service.assertNoSeniorAdmin();
  });
  afterEach(cleanUp);
  afterAll(() => context.close());

  it('checks the live database name', async () => {
    const [{ name }] = await prisma.$queryRaw<
      { name: string }[]
    >`SELECT current_database()::text AS name`;

    await service.assertDatabase(name);
    await expect(service.assertDatabase('other')).rejects.toThrow('instead of');
  });

  it('rolls back a wrong code, then creates one senior admin only', async () => {
    const pending = await prepare();
    const code = codeFor(pending);
    const wrong = code === '000000' ? '000001' : '000000';

    expect(await service.complete(pending, wrong)).toBeNull();
    expect(await prisma.user.count({ where: inDomain })).toBe(0);

    expect(await service.complete(pending, codeFor(pending))).toHaveLength(10);
    const user = await prisma.user.findUniqueOrThrow({
      where: { email: pending.account.email },
      include: { roles: { include: { role: true } }, adminMfa: true },
    });
    expect(user.roles.map((r) => r.role.name)).toEqual(['SENIOR_SUPER_ADMIN']);
    expect(user.adminMfa?.activatedAt).toBeInstanceOf(Date);

    const second = await prepare();
    await expect(service.complete(second, codeFor(second))).rejects.toThrow(
      'already exists',
    );
  });

  it('creates one senior admin when runs collide', async () => {
    for (let round = 0; round < 3; round++) {
      const runs = await Promise.all([1, 2, 3, 4].map(prepare));

      const results = await Promise.allSettled(
        runs.map((pending) => service.complete(pending, codeFor(pending))),
      );

      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      for (const result of results) {
        if (result.status === 'rejected') {
          expect(String(result.reason)).toContain('already exists');
        }
      }
      expect(await prisma.user.count({ where: inDomain })).toBe(1);
      await cleanUp();
    }
  });
});
