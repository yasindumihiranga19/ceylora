import { ConfigService } from '@nestjs/config';
import { verify } from 'argon2';
import { PassThrough } from 'node:stream';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { MfaService } from '../admin-auth/mfa.service.js';
import { totpCode, totpStepAt } from '../admin-auth/totp.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import { AuditService } from '../audit/audit.service.js';
import { confirmDatabase, databaseTarget } from '../cli/command.js';
import {
  CancelledError,
  NodeTerminal,
  type Terminal,
} from '../cli/terminal.js';
import { createFirstSeniorAdmin, MAX_CODE_ATTEMPTS } from './bootstrap.flow.js';
import { BootstrapService } from './bootstrap.service.js';

const PASSWORD = 'Cinnamon#2026';
const EMAIL = 'asha@ceylora.example';
const DATABASE = 'unit_db';
const CANCEL = Symbol('Ctrl+C');

const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

type Answer = string | typeof CANCEL | ((screen: string) => string);

/** Answers each question by its first word or so; lists are used in order. */
class ScriptedTerminal implements Terminal {
  /** Everything ever shown, and what is on the screen now. */
  output = '';
  screen = '';
  readonly hidden: string[] = [];

  constructor(private readonly answers: Record<string, Answer | Answer[]>) {}

  write(line: string): void {
    this.output += `${line}\n`;
    this.screen += `${line}\n`;
  }
  clear(): void {
    this.screen = '';
  }
  async ask(question: string): Promise<string> {
    await Promise.resolve();
    this.write(question);
    const key = Object.keys(this.answers).find((k) => question.includes(k));
    if (!key) throw new Error(`Unexpected question: ${question}`);
    const scripted = this.answers[key];
    const answer = Array.isArray(scripted) ? scripted.shift() : scripted;
    if (answer === undefined) throw new Error(`No answer left: ${question}`);
    if (answer === CANCEL) throw new CancelledError();
    return typeof answer === 'function' ? answer(this.screen) : answer;
  }
  askHidden(question: string): Promise<string> {
    this.hidden.push(question);
    return this.ask(question);
  }
}

const codeFor = (screen: string, offset = 0) => {
  const [, key] = /Or type this key: ([A-Z2-7 ]+)/.exec(screen)!;
  return totpCode(decodeBase32(key), totpStepAt(new Date()) + offset);
};

const answers = (
  overrides: Record<string, Answer | Answer[]> = {},
): Record<string, Answer | Answer[]> => ({
  'Email:': EMAIL,
  'First name': 'Asha',
  'Last name': '',
  'Password (': PASSWORD,
  Repeat: PASSWORD,
  'Is this correct': 'yes',
  '6-digit code': (screen) => codeFor(screen),
  'Store them safely': '',
  ...overrides,
});

describe('First Senior Admin command', () => {
  let prisma: InMemoryPrisma;
  let service: BootstrapService;
  let database: string;

  beforeEach(() => {
    // A code must not expire between being computed and being checked.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-30T10:00:00.000Z'));
    prisma = new InMemoryPrisma();
    database = DATABASE;
    // Used for the database name and for a row lock.
    Object.assign(prisma, {
      $queryRaw: () => Promise.resolve([{ name: database }]),
    });
    for (const name of [
      'SENIOR_SUPER_ADMIN',
      'JUNIOR_SUPER_ADMIN',
      'CUSTOMER',
    ]) {
      prisma.insert('role', { name });
    }
    const client = prisma as unknown as PrismaService;
    const cipher = new MfaSecretCipher(
      new ConfigService({
        MFA_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64'),
      }) as ConstructorParameters<typeof MfaSecretCipher>[0],
    );
    const audit = new AuditService(client);
    service = new BootstrapService(
      client,
      new MfaService(client, cipher, audit),
      audit,
    );
  });
  afterEach(() => vi.useRealTimers());

  const run = async (overrides?: Record<string, Answer | Answer[]>) => {
    const terminal = new ScriptedTerminal(answers(overrides));
    const error = await createFirstSeniorAdmin(
      terminal,
      service,
      DATABASE,
    ).catch((e: unknown) => e as Error);
    return { terminal, error };
  };
  const addUser = (role: string, overrides: Row = {}) => {
    const user = prisma.insert('user', { email: 'x@y.example', ...overrides });
    const { id: roleId } = prisma.rows.role.find((r) => r.name === role)!;
    prisma.insert('userRole', { userId: user.id, roleId });
    return user;
  };
  const expectNothingStored = () => {
    for (const table of [
      'user',
      'userRole',
      'authAccount',
      'adminMfa',
      'mfaRecoveryCode',
      'auditLog',
    ]) {
      expect(prisma.rows[table]).toEqual([]);
    }
  };

  it('creates an active senior admin with MFA on, and no session', async () => {
    const { terminal, error } = await run({
      'Email:': '  Asha@Ceylora.example',
    });

    expect(error).toBeUndefined();
    const [user] = prisma.rows.user;
    expect(prisma.rows.user).toHaveLength(1);
    expect(user).toMatchObject({
      email: EMAIL,
      firstName: 'Asha',
      lastName: null,
      isActive: true,
      isEmailVerified: true,
    });
    const role = prisma.rows.role.find(
      (r) => r.id === prisma.rows.userRole[0].roleId,
    );
    expect(role?.name).toBe('SENIOR_SUPER_ADMIN');
    const { passwordHash } = prisma.rows.authAccount[0] as {
      passwordHash: string;
    };
    expect(passwordHash).toMatch(/^\$argon2id\$/);
    expect(await verify(passwordHash, PASSWORD)).toBe(true);
    expect(prisma.rows.adminMfa[0]).toMatchObject({ userId: user.id });
    expect(prisma.rows.adminMfa[0].activatedAt).toBeInstanceOf(Date);
    expect(prisma.rows.mfaRecoveryCode).toHaveLength(10);
    expect(prisma.rows.session).toEqual([]);
    expect(terminal.output.match(/^ {2}([A-Z2-7]{4}-?){4}$/gm)).toHaveLength(
      10,
    );
  });

  it('never shows the password, and clears the secrets at the end', async () => {
    const { terminal } = await run();

    expect(terminal.hidden).toHaveLength(2);
    expect(terminal.output).not.toContain(PASSWORD);
    expect(terminal.screen).not.toMatch(/key:|[A-Z2-7]{4}-[A-Z2-7]{4}/);
  });

  it.each([true, false])(
    'refuses if a senior admin exists (active: %s)',
    async (isActive) => {
      addUser('SENIOR_SUPER_ADMIN', { isActive });

      const { terminal, error } = await run();

      expect(error?.message).toMatch(/already exists/);
      expect(terminal.output).toBe('');
      expect(prisma.rows.user).toHaveLength(1);
    },
  );

  it('refuses a second run', async () => {
    expect((await run()).error).toBeUndefined();
    const second = await run({ 'Email:': 'other@ceylora.example' });

    expect(second.error?.message).toMatch(/already exists/);
    expect(prisma.rows.user).toHaveLength(1);
  });

  it('lets one of two simultaneous runs win', async () => {
    const results = await Promise.all([
      run(),
      run({ 'Email:': 'other@ceylora.example' }),
    ]);

    const errors = results.map((r) => r.error?.message).filter(Boolean);
    expect(errors).toEqual([expect.stringMatching(/already exists/)]);
    expect(prisma.rows.user).toHaveLength(1);
    expect(prisma.rows.adminMfa).toHaveLength(1);
  });

  it('ignores existing junior admins but never converts any account', async () => {
    const junior = addUser('JUNIOR_SUPER_ADMIN', { email: EMAIL });
    const before = structuredClone(prisma.rows);

    const { error } = await run();

    expect(error?.message).toMatch(/already belongs to an account/);
    expect(prisma.rows).toEqual(before);
    junior.email = 'junior@ceylora.example';
    expect((await run()).error).toBeUndefined();
  });

  it('never converts a customer who registers during the run', async () => {
    const { error } = await run({
      '6-digit code': (screen) => {
        addUser('CUSTOMER', { email: EMAIL });
        return codeFor(screen);
      },
    });

    expect(error?.message).toMatch(/already belongs to an account/);
    expect(prisma.rows.user).toHaveLength(1);
    expect(prisma.rows.adminMfa).toEqual([]);
  });

  it('stores nothing after a wrong code, and allows another try', async () => {
    const { terminal, error } = await run({
      '6-digit code': [
        (screen) => codeFor(screen, 50),
        (screen) => {
          expectNothingStored();
          return codeFor(screen);
        },
      ],
    });

    expect(error).toBeUndefined();
    expect(terminal.output).toContain('That code is not correct');
    expect(prisma.rows.user).toHaveLength(1);
  });

  it('gives up after too many wrong codes', async () => {
    const wrong: Answer = (screen) => codeFor(screen, 50);
    const { error } = await run({
      '6-digit code': Array<Answer>(MAX_CODE_ATTEMPTS).fill(wrong),
    });

    expect(error?.message).toBe('Too many wrong codes.');
    expectNothingStored();
  });

  it('applies the same input rules as the API', async () => {
    const { terminal, error } = await run({
      'Email:': ['nope', EMAIL],
      'First name': [' ', 'Asha'],
      'Password (': ['weak', PASSWORD, PASSWORD],
      Repeat: ['Different#2026', PASSWORD],
      '6-digit code': ['12', (screen) => codeFor(screen)],
    });

    expect(error).toBeUndefined();
    for (const message of [
      'Email must be a valid email address',
      'First name is required',
      'Password must be at least 8 characters',
      'The passwords do not match.',
      'Code must be 6 digits',
    ]) {
      expect(terminal.output).toContain(message);
    }
  });

  it('stores nothing if the details are not confirmed', async () => {
    const { error } = await run({ 'Is this correct': 'no' });

    expect(error?.message).toBe('Not confirmed.');
    expectNothingStored();
  });

  it.each(['Email:', 'Password (', '6-digit code'])(
    'stores nothing if cancelled at "%s"',
    async (question) => {
      const { error } = await run({ [question]: CANCEL });

      expect(error).toBeInstanceOf(CancelledError);
      expectNothingStored();
    },
  );

  it('still reports success if closed while showing recovery codes', async () => {
    const { terminal, error } = await run({ 'Store them safely': CANCEL });

    expect(error).toBeUndefined();
    expect(prisma.rows.user).toHaveLength(1);
    expect(terminal.screen).toContain('Done.');
    expect(terminal.screen).not.toMatch(/[A-Z2-7]{4}-[A-Z2-7]{4}/);
  });

  it('stops if connected to a database other than the confirmed one', async () => {
    database = 'somewhere_else';

    const { error } = await run();

    expect(error?.message).toContain('somewhere_else');
    expectNothingStored();
  });

  it('records the creation without an actor, and MFA by the new admin', async () => {
    await run();

    const { id } = prisma.rows.user[0];
    expect(
      prisma.rows.auditLog.map((r) => [r.action, r.actorUserId, r.targetId]),
    ).toEqual([
      ['SENIOR_ADMIN_BOOTSTRAPPED', null, id],
      ['ADMIN_MFA_ACTIVATED', id, id],
    ]);
  });

  it.each(['mfaRecoveryCode', 'auditLog'])(
    'rolls back if storing %s fails',
    async (table) => {
      prisma.failNextWrite = table;

      expect((await run()).error?.message).toBe('Simulated database failure');
      expectNothingStored();
    },
  );

  describe('confirming the database', () => {
    const url =
      'postgresql://bob:s3cret@db.example:5433/ceylora_x?schema=public';

    it('shows where it points, without credentials', async () => {
      const terminal = new ScriptedTerminal({ 'Type the': 'ceylora_x' });

      await confirmDatabase(terminal, 'Title', databaseTarget(url));

      expect(terminal.output).toContain('ceylora_x');
      expect(terminal.output).toContain('db.example:5433');
      expect(terminal.output).not.toMatch(/bob|s3cret/);
    });

    it('shows a host that overrides the one in the URL', () => {
      expect(databaseTarget(`${url}&host=10.0.0.9`).host).toBe('10.0.0.9');
    });

    it.each(['', 'yes', 'CEYLORA_X'])('stops on %j', async (typed) => {
      const terminal = new ScriptedTerminal({ 'Type the': typed });

      await expect(
        confirmDatabase(terminal, 'Title', databaseTarget(url)),
      ).rejects.toThrow('does not match');
    });
  });

  describe('NodeTerminal', () => {
    let input: PassThrough;
    let terminal: NodeTerminal;
    let shown: string;

    beforeEach(() => {
      input = new PassThrough();
      const output = new PassThrough();
      shown = '';
      output.on('data', (chunk: Buffer) => (shown += chunk.toString()));
      terminal = new NodeTerminal(input, output);
    });
    afterEach(() => terminal.close());

    it('echoes normal answers but not hidden ones', async () => {
      const name = terminal.ask('Name: ');
      input.write('Asha\r');
      expect(await name).toBe('Asha');
      const password = terminal.askHidden('Password: ');
      input.write('  p#ss W0rd \r');
      expect(await password).toBe('  p#ss W0rd ');
      const next = terminal.ask('Next: ');
      // The up arrow must not recall the password.
      input.write('\x1b[A\r');
      expect(await next).toBe('');

      expect(shown).toContain('Asha');
      expect(shown).toContain('Password: ');
      expect(shown).not.toContain('W0rd');
    });

    it.each(['ask', 'askHidden'] as const)(
      'ends a pending %s on Ctrl+C',
      async (method) => {
        const answer = terminal[method]('Question: ');
        input.write('\x03');

        await expect(answer).rejects.toBeInstanceOf(CancelledError);
        await expect(terminal.ask('Again: ')).rejects.toBeInstanceOf(
          CancelledError,
        );
        terminal.close();
        expect(input.destroyed).toBe(true);
      },
    );
  });
});
