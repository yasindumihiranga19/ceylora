import { ConfigService } from '@nestjs/config';
import { argon2id, hash } from 'argon2';
import { randomUUID } from 'node:crypto';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import {
  type Answer,
  CANCEL,
  decodeBase32,
  ScriptedTerminal,
} from '../../test/support/scripted-terminal.js';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { MfaService } from '../admin-auth/mfa.service.js';
import {
  generateTotpSecret,
  totpCode,
  totpStepAt,
} from '../admin-auth/totp.js';
import { AuditService } from '../audit/audit.service.js';
import {
  generateRecoveryKey,
  normalizeRecoveryCode,
} from '../admin-auth/recovery-codes.js';
import { hashSecureToken } from '../auth/secure-token.js';
import { CancelledError } from '../cli/terminal.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import {
  issueRecoveryKey,
  MAX_CODE_ATTEMPTS,
  recoverSeniorAdmin,
} from './recovery.flow.js';
import { RecoveryService } from './recovery.service.js';

const DATABASE = 'unit_db';
const PASSWORD = 'Cinnamon#2026';
const EMAIL = 'asha@ceylora.example';
const NOW = new Date('2026-12-30T10:00:00.000Z');

const step = (offset = 0) => totpStepAt(new Date()) + offset;
const newCode = (screen: string, offset = 0) => {
  const [, key] = /Or type this key: ([A-Z2-7 ]+)/.exec(screen)!;
  return totpCode(decodeBase32(key), step(offset));
};

const hashOf = (key: string) => hashSecureToken(normalizeRecoveryCode(key));
const keyIn = ({ output }: ScriptedTerminal) =>
  /^ {2}((?:[A-Z2-7]{4}-){7}[A-Z2-7]{4})$/m.exec(output)![1];

describe('Senior Admin recovery command', () => {
  let prisma: InMemoryPrisma;
  let service: RecoveryService;
  let mfa: MfaService;
  let cipher: MfaSecretCipher;
  let passwordHash: string;
  let target: Row;
  let isOwner: boolean;
  let recoveryKey: string;

  beforeAll(async () => {
    passwordHash = await hash(PASSWORD, {
      type: argon2id,
      memoryCost: 1024,
      timeCost: 2,
      parallelism: 1,
    });
  });
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);
    prisma = new InMemoryPrisma();
    isOwner = true;
    // Used for the database name and for the owner check.
    Object.assign(prisma, {
      $queryRaw: () => Promise.resolve([{ name: DATABASE, owner: isOwner }]),
    });
    for (const name of [
      'SENIOR_SUPER_ADMIN',
      'JUNIOR_SUPER_ADMIN',
      'CUSTOMER',
    ]) {
      prisma.insert('role', { name });
    }
    const client = prisma as unknown as PrismaService;
    cipher = new MfaSecretCipher(
      new ConfigService({
        MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
      }) as ConstructorParameters<typeof MfaSecretCipher>[0],
    );
    const audit = new AuditService(client);
    mfa = new MfaService(client, cipher, audit);
    service = new RecoveryService(client, mfa, audit);
    target = addAdmin(EMAIL);
    recoveryKey = generateRecoveryKey();
    prisma.insert('adminRecoveryKey', {
      userId: target.id,
      keyHash: hashOf(recoveryKey),
    });
  });
  afterEach(() => vi.useRealTimers());

  function addAdmin(
    email: string,
    overrides: Row = {},
    role = 'SENIOR_SUPER_ADMIN',
  ): Row {
    const user = prisma.insert('user', {
      email,
      firstName: 'Admin',
      isEmailVerified: true,
      ...overrides,
    });
    const { id: roleId } = prisma.rows.role.find((r) => r.name === role)!;
    prisma.insert('userRole', { userId: user.id, roleId });
    prisma.insert('authAccount', {
      userId: user.id,
      provider: 'EMAIL',
      passwordHash,
    });
    const secret = generateTotpSecret();
    prisma.insert('adminMfa', {
      userId: user.id,
      secretEncrypted: cipher.encrypt(secret, user.id as string),
      activatedAt: NOW,
      lockedUntil: new Date(NOW.getTime() + 60_000),
    });
    prisma.insert('session', { userId: user.id, revokedAt: null });
    prisma.insert('mfaRecoveryCode', {
      userId: user.id,
      codeHash: hashSecureToken(`OLD${email}`),
    });
    prisma.insert('adminLoginChallenge', {
      userId: user.id,
      tokenHash: randomUUID(),
      consumedAt: null,
    });
    return { ...user, secret };
  }
  const mfaOf = ({ id }: Row) =>
    prisma.rows.adminMfa.find((r) => r.userId === id)!;
  const of = (table: string, { id }: Row) =>
    prisma.rows[table].filter((r) => r.userId === id);
  const storedKey = () => prisma.rows.adminRecoveryKey[0].keyHash as string;
  const actions = () => prisma.rows.auditLog.map((r) => r.action as string);

  const run = async (overrides: Record<string, Answer | Answer[]> = {}) => {
    const terminal = new ScriptedTerminal({
      'identity check': 'yes',
      'Senior Admin email': EMAIL,
      'Password (': PASSWORD,
      'Offline recovery key': recoveryKey,
      'from the new authenticator': (screen) => newCode(screen),
      'Store them safely': '',
      'Check what you wrote': '',
      ...overrides,
    });
    const error = await recoverSeniorAdmin(terminal, service, DATABASE).catch(
      (e: unknown) => e as Error,
    );
    return { terminal, error };
  };
  /** Everything except the audit log. */
  const snapshot = () => {
    const { auditLog: _, ...rows } = structuredClone(prisma.rows);
    return rows;
  };

  it('replaces the authenticator, codes and sessions of the only senior', async () => {
    const before = mfaOf(target).secretEncrypted as string;

    const { terminal, error } = await run();

    expect(error).toBeUndefined();
    const after = mfaOf(target);
    expect(after.secretEncrypted).not.toBe(before);
    expect(after).toMatchObject({
      activatedAt: NOW,
      lockedUntil: null,
      failedAttempts: 0,
    });
    expect(of('session', target)[0].revokedAt).toEqual(NOW);
    expect(of('adminLoginChallenge', target)[0].consumedAt).toEqual(NOW);
    const codes = of('mfaRecoveryCode', target);
    expect(codes).toHaveLength(11);
    expect(codes.filter((c) => !c.revokedAt)).toHaveLength(10);
    expect(codes[0].revokedAt).toEqual(NOW);
    // Still the same active senior admin, and not signed in.
    expect(prisma.rows.user).toHaveLength(1);
    expect(prisma.rows.user[0].isActive).toBe(true);
    expect(prisma.rows.session).toHaveLength(1);
    expect(terminal.output).toContain('Case number');
  });

  it('accepts only the new authenticator afterwards', async () => {
    await run();
    const accept = (secret: Buffer) =>
      prisma.$transaction((tx) =>
        mfa.acceptTotp(
          tx as unknown as Parameters<MfaService['acceptTotp']>[0],
          target.id as string,
          totpCode(secret, step(1)),
          new Date(),
        ),
      );

    await expect(accept(target.secret as Buffer)).rejects.toThrow('Invalid');
    const { secretEncrypted } = mfaOf(target) as { secretEncrypted: string };
    await accept(cipher.decrypt(secretEncrypted, target.id as string));
  });

  it('records it without an actor, under one case number', async () => {
    const { terminal } = await run();

    expect(
      prisma.rows.auditLog.map((r) => [r.action, r.actorUserId, r.targetId]),
    ).toEqual([
      ['SENIOR_ADMIN_RECOVERY_STARTED', null, target.id],
      ['SENIOR_ADMIN_MFA_RECOVERED', null, target.id],
      ['SENIOR_ADMIN_RECOVERY_KEY_ISSUED', null, target.id],
      ['ADMIN_MFA_ACTIVATED', target.id, target.id],
    ]);
    const [, caseId] = /Case number: (\S+)/.exec(terminal.output)!;
    expect(prisma.rows.auditLog.map((r) => r.metadata as Row)).toEqual([
      { caseId },
      { caseId, sessionsRevoked: 1 },
      {},
      {},
    ]);
  });

  it('never shows the password or the old key, and clears the secrets at the end', async () => {
    const { terminal } = await run();

    expect(terminal.output).not.toContain(PASSWORD);
    expect(terminal.output).not.toContain(recoveryKey);
    expect(terminal.hidden).toHaveLength(2);
    expect(terminal.screen).not.toMatch(/key:|[A-Z2-7]{4}-[A-Z2-7]{4}/);
  });

  it('spends the recovery key and issues the next one', async () => {
    const { terminal } = await run();
    const next = keyIn(terminal);

    expect(next).not.toBe(recoveryKey);
    expect(prisma.rows.adminRecoveryKey).toHaveLength(1);
    expect(storedKey()).toBe(hashOf(next));
    const again = await run();
    expect(again.error?.message).toContain('not the current recovery key');
    expect((await run({ 'Offline recovery key': next })).error).toBeUndefined();
  });

  it('accepts the key however it is typed', async () => {
    const typed = recoveryKey.toLowerCase().replaceAll('-', ' ');
    expect(
      (await run({ 'Offline recovery key': typed })).error,
    ).toBeUndefined();
  });

  it('lets one of two simultaneous recoveries with one key win', async () => {
    const results = await Promise.all([run(), run()]);

    const errors = results.map((r) => r.error?.message).filter(Boolean);
    expect(errors).toHaveLength(1);
    expect(
      actions().filter((a) => a === 'SENIOR_ADMIN_MFA_RECOVERED'),
    ).toHaveLength(1);
  });

  it.each(['emergency', 'yes', ''])(
    'is not authorized by typing %j instead of the key',
    async (typed) => {
      const before = snapshot();

      const { error } = await run({
        'Offline recovery key': [typed, CANCEL],
      });

      expect(error).toBeInstanceOf(CancelledError);
      expect(snapshot()).toEqual(before);
    },
  );

  it('refuses if no recovery key was prepared', async () => {
    prisma.rows.adminRecoveryKey = [];
    const before = snapshot();

    const { terminal, error } = await run();

    expect(error?.message).toContain('not the current recovery key');
    expect(terminal.output).not.toContain('Or type this key');
    expect(snapshot()).toEqual(before);
    expect(prisma.rows.auditLog.at(-1)?.metadata).toEqual({
      reason: 'NO_RECOVERY_KEY',
    });
  });

  it("refuses another senior admin's key", async () => {
    addAdmin('other@ceylora.example');

    const { error } = await run({
      'Senior Admin email': 'other@ceylora.example',
    });

    expect(error?.message).toContain('not the current recovery key');
  });

  describe('preparing the recovery key', () => {
    const prepare = async (
      overrides: Record<string, Answer | Answer[]> = {},
    ) => {
      mfaOf(target).lockedUntil = null;
      const terminal = new ScriptedTerminal({
        'Senior Admin email': EMAIL,
        'Password (': PASSWORD,
        'from your authenticator': () =>
          totpCode(target.secret as Buffer, step()),
        'Check what you wrote': '',
        ...overrides,
      });
      const error = await issueRecoveryKey(terminal, service, DATABASE).catch(
        (e: unknown) => e as Error,
      );
      return { terminal, error };
    };

    it('replaces the earlier key, and changes nothing else', async () => {
      const mfaBefore = mfaOf(target).secretEncrypted as string;

      const { terminal, error } = await prepare();

      expect(error).toBeUndefined();
      const issued = keyIn(terminal);
      expect(storedKey()).toBe(hashOf(issued));
      expect(terminal.screen).not.toContain(issued);
      expect(terminal.output).not.toContain(PASSWORD);
      expect(mfaOf(target).secretEncrypted).toBe(mfaBefore);
      expect(of('session', target)[0].revokedAt).toBeNull();
      expect(actions()).toEqual(['SENIOR_ADMIN_RECOVERY_KEY_ISSUED']);
      expect(JSON.stringify(prisma.rows)).not.toContain(issued);
      expect((await run()).error?.message).toContain('not the current');
    });

    it('still reports success if closed while the key is shown', async () => {
      const { terminal, error } = await prepare({
        'Check what you wrote': CANCEL,
      });

      expect(error).toBeUndefined();
      expect(terminal.screen).toContain('Done.');
    });

    it('needs the working authenticator, and counts wrong codes', async () => {
      const { error } = await prepare({ 'from your authenticator': '000000' });

      expect(error?.message).toContain('Too many wrong codes');
      expect(mfaOf(target).lockedUntil).toBeInstanceOf(Date);
      expect(storedKey()).toBe(hashOf(recoveryKey));
    });

    it('needs the password and the database owner', async () => {
      expect(
        (await prepare({ 'Password (': 'Wrong#2026' })).error,
      ).toBeDefined();
      isOwner = false;
      expect((await prepare()).error?.message).toContain('database owner');
      expect(storedKey()).toBe(hashOf(recoveryKey));
    });

    it('keeps the earlier key if the change cannot be recorded', async () => {
      const { error } = await prepare({
        'from your authenticator': () => {
          prisma.failNextWrite = 'auditLog';
          return totpCode(target.secret as Buffer, step());
        },
      });

      expect(error?.message).toBe('Simulated database failure');
      expect(storedKey()).toBe(hashOf(recoveryKey));
    });
  });

  it('needs the database owner', async () => {
    isOwner = false;

    const { terminal, error } = await run();

    expect(error?.message).toContain('database owner');
    expect(terminal.output).toBe('');
  });

  it.each<[string, Record<string, Answer>]>([
    ['a wrong password', { 'Password (': 'Wrong#2026' }],
    ['an unknown email', { 'Senior Admin email': 'nobody@ceylora.example' }],
    ['no identity check', { 'identity check': 'no' }],
    ['a wrong key', { 'Offline recovery key': generateRecoveryKey() }],
    ['a cancelled run', { 'from the new authenticator': CANCEL }],
  ])('changes nothing with %s', async (_, overrides) => {
    const before = snapshot();

    const { error } = await run(overrides);

    expect(error).toBeInstanceOf(Error);
    expect(snapshot()).toEqual(before);
    expect(actions()).not.toContain('SENIOR_ADMIN_MFA_RECOVERED');
  });

  it('keeps a trace of refused and cancelled attempts', async () => {
    await run({ 'Password (': 'Wrong#2026' });
    await run({ 'Offline recovery key': generateRecoveryKey() });
    const { error } = await run({ 'from the new authenticator': CANCEL });

    expect(error).toBeInstanceOf(CancelledError);
    expect(prisma.rows.auditLog.map((r) => [r.action, r.result])).toEqual([
      ['SENIOR_ADMIN_RECOVERY_DENIED', 'DENIED'],
      ['SENIOR_ADMIN_RECOVERY_DENIED', 'DENIED'],
      ['SENIOR_ADMIN_RECOVERY_STARTED', 'SUCCESS'],
    ]);
  });

  it.each([
    ['a junior admin', {}, 'JUNIOR_SUPER_ADMIN'],
    ['a customer', {}, 'CUSTOMER'],
    ['a disabled senior admin', { isActive: false }, 'SENIOR_SUPER_ADMIN'],
  ])('refuses to recover %s', async (_, overrides, role) => {
    addAdmin('other@ceylora.example', overrides, role);
    const before = snapshot();

    const { error } = await run({
      'Senior Admin email': 'other@ceylora.example',
    });

    expect(error?.message).toContain('Not an active Senior Admin');
    expect(snapshot()).toEqual(before);
  });

  it('gives up after too many wrong codes, changing nothing', async () => {
    const before = snapshot();
    const wrong: Answer = (screen) => newCode(screen, 50);

    const { error } = await run({
      'from the new authenticator':
        Array<Answer>(MAX_CODE_ATTEMPTS).fill(wrong),
    });

    expect(error?.message).toContain('Too many wrong codes');
    expect(snapshot()).toEqual(before);
    expect(prisma.rows.auditLog.at(-1)?.metadata).toEqual({
      reason: 'WRONG_CODES',
    });
  });

  it.each(['session', 'mfaRecoveryCode', 'adminRecoveryKey', 'auditLog'])(
    'rolls everything back if writing %s fails',
    async (table) => {
      const before = snapshot();

      const { error } = await run({
        'from the new authenticator': (screen) => {
          prisma.failNextWrite = table;
          return newCode(screen);
        },
      });

      expect(error?.message).toBe('Simulated database failure');
      expect(snapshot()).toEqual(before);
    },
  );

  it('changes nothing if the attempt cannot be recorded', async () => {
    const before = snapshot();
    prisma.failNextWrite = 'auditLog';

    const { terminal, error } = await run();

    expect(error?.message).toBe('Simulated database failure');
    expect(snapshot()).toEqual(before);
    expect(terminal.output).not.toContain('Or type this key');
  });
});
