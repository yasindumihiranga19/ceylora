import { ConfigService } from '@nestjs/config';
import { randomBytes, randomUUID } from 'node:crypto';
import { InMemoryPrisma } from '../../test/support/in-memory-prisma.js';
import {
  type Answer,
  ScriptedTerminal,
} from '../../test/support/scripted-terminal.js';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { generateTotpSecret } from '../admin-auth/totp.js';
import { AuditService } from '../audit/audit.service.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import { rotateMfaKeys } from './key-rotation.flow.js';
import { KeyRotationService } from './key-rotation.service.js';

const DATABASE = 'unit_db';
const KEY_1 = randomBytes(32).toString('base64');
const KEY_2 = randomBytes(32).toString('base64');

const cipherWith = (
  active: number,
  first: string | null = KEY_1,
  others = [`2:${KEY_2}`],
) =>
  new MfaSecretCipher(
    new ConfigService({
      MFA_ENCRYPTION_KEY: first ?? undefined,
      MFA_ENCRYPTION_KEYS: others,
      MFA_ENCRYPTION_ACTIVE_VERSION: active,
    }) as ConstructorParameters<typeof MfaSecretCipher>[0],
  );

describe('MFA key rotation command', () => {
  const old = cipherWith(1);
  const current = cipherWith(2);
  let prisma: InMemoryPrisma;
  let secrets: Map<string, Buffer>;

  const run = async (
    answers: Record<string, Answer> = { 'Type that number': '4' },
    cipher = current,
  ) => {
    const client = prisma as unknown as PrismaService;
    const terminal = new ScriptedTerminal(answers);
    const error = await rotateMfaKeys(
      terminal,
      new KeyRotationService(client, cipher, new AuditService(client)),
      DATABASE,
    ).catch((e: unknown) => e as Error);
    return { terminal, error };
  };
  const newSecret = (userId: string, cipher = old) => {
    const secret = generateTotpSecret();
    secrets.set(userId, secret);
    return cipher.encrypt(secret, userId);
  };
  const stored = () =>
    [
      ...prisma.rows.adminMfa.map((r) => [r.userId, r.secretEncrypted]),
      ...prisma.rows.adminInvitationEnrollment.map((r) => [
        r.accountId,
        r.secretEncrypted,
      ]),
    ] as [string, string][];
  const expectAllReadable = (cipher = current) => {
    expect(stored()).toHaveLength(secrets.size);
    for (const [userId, value] of stored()) {
      expect(cipher.decrypt(value, userId)).toEqual(secrets.get(userId));
    }
  };
  const versions = () =>
    stored()
      .map(([, value]) => value.split('.')[0])
      .toSorted();

  beforeEach(() => {
    prisma = new InMemoryPrisma();
    secrets = new Map();
    Object.assign(prisma, {
      $queryRaw: () => Promise.resolve([{ name: DATABASE }]),
    });
    for (let i = 0; i < 3; i++) {
      const userId = randomUUID();
      prisma.insert('adminMfa', {
        userId,
        secretEncrypted: newSecret(userId),
        activatedAt: new Date(),
        lastUsedStep: 5,
      });
    }
    const accountId = randomUUID();
    prisma.insert('adminInvitationEnrollment', {
      invitationId: randomUUID(),
      accountId,
      secretEncrypted: newSecret(accountId),
    });
  });

  it('moves every record to the active key, keeping each secret', async () => {
    const { terminal, error } = await run();

    expect(error).toBeUndefined();
    expect(versions()).toEqual(['v2', 'v2', 'v2', 'v2']);
    expectAllReadable();
    // The old key is no longer needed.
    expectAllReadable(cipherWith(2, null));
    expect(prisma.rows.adminMfa.every((r) => r.lastUsedStep === 5)).toBe(true);
    expect(terminal.output).toContain('Verified: every record decrypts');
  });

  it('records each change without a secret', async () => {
    await run();

    expect(prisma.rows.auditLog.map((r) => [r.action, r.targetId])).toEqual([
      ...prisma.rows.adminMfa.map((r) => ['ADMIN_MFA_KEY_ROTATED', r.userId]),
      [
        'ADMIN_INVITATION_MFA_KEY_ROTATED',
        prisma.rows.adminInvitationEnrollment[0].invitationId,
      ],
    ]);
    for (const { metadata } of prisma.rows.auditLog) {
      expect(metadata).toEqual({ fromVersion: 1, toVersion: 2 });
    }
  });

  it('shows no key and no secret', async () => {
    const { terminal } = await run();

    for (const hidden of [
      KEY_1,
      KEY_2,
      ...stored().map(([, value]) => value),
      ...[...secrets.values()].map((s) => s.toString('base64url')),
    ]) {
      expect(terminal.output).not.toContain(hidden);
    }
  });

  it('stays readable when interrupted, and resumes where it stopped', async () => {
    const update = prisma as unknown as {
      adminMfa: { updateMany: (args: object) => Promise<unknown> };
    };
    const original = update.adminMfa.updateMany;
    let calls = 0;
    update.adminMfa.updateMany = (args) => {
      if (++calls === 2) return Promise.reject(new Error('connection lost'));
      return original(args);
    };
    expect((await run()).error?.message).toBe('connection lost');
    expect(versions()).toEqual(['v1', 'v1', 'v1', 'v2']);
    expect(prisma.rows.auditLog).toHaveLength(1);
    expectAllReadable();

    const { error } = await run({ 'Type that number': '3' });

    expect(error).toBeUndefined();
    expect(versions()).toEqual(['v2', 'v2', 'v2', 'v2']);
    expect(prisma.rows.auditLog).toHaveLength(4);
    expectAllReadable();
  });

  it('changes nothing if the audit record cannot be saved', async () => {
    prisma.failNextWrite = 'auditLog';

    expect((await run()).error?.message).toBe('Simulated database failure');
    expect(versions()).toEqual(['v1', 'v1', 'v1', 'v1']);
  });

  it('never overwrites a secret stored meanwhile, and asks to run again', async () => {
    const [row] = prisma.rows.adminMfa;
    const { error } = await run({
      'Type that number': () => {
        // After the count, before the change; then once more during it.
        const transaction = prisma.$transaction.bind(prisma);
        prisma.$transaction = (work) => {
          row.secretEncrypted = newSecret(row.userId as string);
          prisma.$transaction = transaction;
          return transaction(work);
        };
        return '4';
      },
    });

    expect(error?.message).toContain('1 records still use another key');
    expectAllReadable();
    expect((await run({ 'Type that number': '1' })).error).toBeUndefined();
    expectAllReadable();
  });

  it.each([
    ['a wrong old key', cipherWith(2, randomBytes(32).toString('base64'))],
    ['a missing old key', cipherWith(2, null)],
  ])('changes nothing with %s, and names the records', async (_, cipher) => {
    const before = structuredClone(prisma.rows);

    const { error } = await run({}, cipher);

    expect(error?.message).toContain('4 records cannot be decrypted');
    expect(error?.message).toContain(prisma.rows.adminMfa[0].userId);
    expect(prisma.rows).toEqual(before);
  });

  it('rotates nothing if one record is damaged', async () => {
    prisma.rows.adminMfa[1].secretEncrypted = 'v1.x.y.z';

    const { error } = await run({});

    expect(error?.message).toContain('1 records cannot be decrypted');
    expect(versions()).toEqual(['v1', 'v1', 'v1', 'v1']);
  });

  it('goes back to the old key the same way', async () => {
    await run();

    expect((await run(undefined, cipherWith(1))).error).toBeUndefined();

    expect(versions()).toEqual(['v1', 'v1', 'v1', 'v1']);
    expectAllReadable(cipherWith(1, KEY_1, []));
  });

  it('only verifies when nothing is outdated', async () => {
    const { terminal, error } = await run({}, old);

    expect(error).toBeUndefined();
    expect(terminal.output).toContain(
      'Verified: every record decrypts with v1',
    );
    expect(prisma.rows.auditLog).toEqual([]);
  });

  it.each(['', 'yes', '3'])('changes nothing on %j', async (typed) => {
    const { error } = await run({ 'Type that number': typed });

    expect(error?.message).toContain('Nothing was changed');
    expect(versions()).toEqual(['v1', 'v1', 'v1', 'v1']);
  });
});
