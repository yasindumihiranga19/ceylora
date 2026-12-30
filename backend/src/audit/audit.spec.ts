import { Logger } from '@nestjs/common';
import type { PrismaService } from '../prisma/prisma.service.js';
import {
  AUDIT_ACTIONS,
  AUDIT_EVENTS,
  type AuditEvent,
  readableMetadata,
} from './audit-events.js';
import { safeIpAddress, safeUserAgent } from './audit-sanitizer.js';
import { AuditService } from './audit.service.js';

const USER = '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b';
const event: AuditEvent<'ADMIN_SESSIONS_REVOKED'> = {
  action: 'ADMIN_SESSIONS_REVOKED',
  actorUserId: USER,
  targetId: USER,
  origin: { ipAddress: '203.0.113.9', userAgent: 'Mozilla/5.0' },
  metadata: { sessionsRevoked: 2 },
};
const denial: AuditEvent<'AUTHORIZATION_DENIED'> = {
  action: 'AUTHORIZATION_DENIED',
  actorUserId: USER,
  targetId: 'Some.route',
  origin: {},
  metadata: { reason: 'MFA_REQUIRED', omitted: 0 },
};

describe('AuditService', () => {
  const own = { auditLog: { create: vi.fn() } };
  const tx = { auditLog: { create: vi.fn() } };
  const service = new AuditService(own as unknown as PrismaService);
  const record = (e: object) =>
    service.record(tx as never, e as unknown as AuditEvent);
  let logged: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.clearAllMocks();
    logged = vi.spyOn(Logger.prototype, 'error').mockReturnValue(undefined);
  });
  afterEach(() => vi.restoreAllMocks());

  it("writes through the caller's transaction, with target and result from the catalogue", async () => {
    await record(event);

    expect(own.auditLog.create).not.toHaveBeenCalled();
    expect(tx.auditLog.create).toHaveBeenCalledExactlyOnceWith({
      select: { id: true },
      data: {
        actorUserId: USER,
        action: 'ADMIN_SESSIONS_REVOKED',
        targetType: 'USER',
        targetId: USER,
        result: 'SUCCESS',
        ipAddress: '203.0.113.9',
        userAgent: 'Mozilla/5.0',
        metadata: { sessionsRevoked: 2 },
      },
    });
  });

  it.each([
    { sessionsRevoked: 2, password: 'hunter2' },
    { sessionsRevoked: 'hunter2' },
    { sessionsRevoked: -1 },
    {},
    null,
  ])('refuses metadata %j without quoting it', async (metadata) => {
    const error = await record({ ...event, metadata }).catch((e: Error) => e);

    expect(String(error)).toContain('Invalid audit metadata');
    expect(String(error)).not.toContain('hunter2');
    expect(tx.auditLog.create).not.toHaveBeenCalled();
  });

  it.each(['a b', 'x'.repeat(101), '/admin?token=abc'])(
    'refuses the target %j',
    async (targetId) => {
      await expect(record({ ...event, targetId })).rejects.toThrow(
        'Invalid audit target',
      );
    },
  );

  it('lets a failed write fail the transaction', async () => {
    tx.auditLog.create.mockRejectedValueOnce(new Error('down'));

    await expect(record(event)).rejects.toThrow('down');
  });

  it('logs a denial it cannot save, without the error message', async () => {
    own.auditLog.create.mockRejectedValueOnce(
      Object.assign(new Error('postgresql://bob:hunter2@db'), {
        code: 'P1001',
      }),
    );

    await expect(service.recordDenial(denial)).resolves.toBeUndefined();

    const output = JSON.stringify(logged.mock.calls);
    expect(output).toContain('AUTHORIZATION_DENIED');
    expect(output).toContain('P1001');
    expect(output).not.toContain('hunter2');
  });
});

describe('event catalogue', () => {
  // Guards future events: only types that cannot carry a secret are allowed.
  it.each(AUDIT_ACTIONS)('%s has no free-text metadata', (action) => {
    const { shape } = AUDIT_EVENTS[action].metadata;
    for (const [field, schema] of Object.entries(shape)) {
      const accepts = (value: unknown) => schema.safeParse(value).success;
      expect([field, accepts('hunter2')]).toEqual([field, false]);
      expect([field, accepts({ any: 'thing' })]).toEqual([field, false]);
      expect(field).not.toMatch(/pass|token|secret|cookie|otp|code|hash|key/i);
    }
    expect(action.length).toBeLessThanOrEqual(64);
  });

  it('reads only allowed metadata, and none for unknown actions', () => {
    expect(
      readableMetadata('ADMIN_SESSIONS_REVOKED', { sessionsRevoked: 1, x: 2 }),
    ).toEqual({ sessionsRevoked: 1 });
    for (const action of ['RETIRED', 'toString', '__proto__']) {
      expect(readableMetadata(action, { x: 1 })).toEqual({});
    }
    expect(readableMetadata('ADMIN_SESSIONS_REVOKED', 'text')).toEqual({});
  });
});

describe('request origin', () => {
  it.each([
    ['203.0.113.9', '203.0.113.9'],
    ['::ffff:127.0.0.1', '::ffff:127.0.0.1'],
    ['2001:db8::1', '2001:db8::1'],
    ['not-an-ip', null],
    ['1.2.3.4, 5.6.7.8', null],
    [`fe80::1%${'x'.repeat(60)}`, null],
    [undefined, null],
  ])('keeps only a real IP address: %j', (value, expected) => {
    expect(safeIpAddress(value)).toBe(expected);
  });

  it('cleans the user agent', () => {
    const chrome =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';
    expect(safeUserAgent(chrome)).toBe(chrome);
    expect(safeUserAgent('a\r\nfake log line\0')).toBe('afake log line');
    expect(safeUserAgent(`x ${'A1_-'.repeat(11)} y`)).toBe('x [redacted] y');
    expect(safeUserAgent('ab '.repeat(200))).toHaveLength(255);
    expect(safeUserAgent(' \n ')).toBeNull();
    expect(safeUserAgent(undefined)).toBeNull();
  });
});
