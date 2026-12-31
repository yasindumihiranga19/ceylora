import { Logger } from '@nestjs/common';
import {
  InMemoryPrisma,
  type Row,
} from '../../test/support/in-memory-prisma.js';
import { AuditService } from '../audit/audit.service.js';
import {
  REGISTRATION_NOTICE_COOLDOWN_MS,
  RegistrationNoticeService,
} from './registration-notice.service.js';

const START = new Date('2026-12-22T10:00:00.000Z');
const EMAIL = 'nimal@ceylora.example';
const origin = { ipAddress: '203.0.113.7', userAgent: 'Mozilla/5.0' };

describe('RegistrationNoticeService', () => {
  let prisma: InMemoryPrisma;
  let service: RegistrationNoticeService;
  const mailer = { sendRegistrationNotice: vi.fn() };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(START);
    prisma = new InMemoryPrisma();
    service = new RegistrationNoticeService(
      prisma as never,
      new AuditService(prisma as never),
      mailer as never,
    );
    mailer.sendRegistrationNotice.mockResolvedValue(undefined);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  function addUser(overrides: Row = {}, roleName = 'CUSTOMER'): Row {
    const user = prisma.insert('user', { email: EMAIL, ...overrides });
    const role = prisma.insert('role', { name: roleName });
    prisma.insert('userRole', { userId: user.id, roleId: role.id });
    prisma.insert('authAccount', { userId: user.id, provider: 'EMAIL' });
    return user;
  }

  const notify = () => service.notify(EMAIL, origin);

  it.each([true, false])(
    'sends only the address to an account with isEmailVerified %s',
    async (isEmailVerified) => {
      const user = addUser({ isEmailVerified });

      await notify();

      expect(mailer.sendRegistrationNotice).toHaveBeenCalledWith({ to: EMAIL });
      expect(prisma.rows.auditLog).toEqual([
        expect.objectContaining({
          action: 'CUSTOMER_REGISTRATION_NOTICE_REQUESTED',
          actorUserId: null,
          targetId: user.id,
          metadata: {},
        }),
      ]);
    },
  );

  it('sends at most one a day', async () => {
    addUser();

    await Promise.all([notify(), notify(), notify()]);
    vi.setSystemTime(START.getTime() + REGISTRATION_NOTICE_COOLDOWN_MS - 1);
    await notify();
    expect(mailer.sendRegistrationNotice).toHaveBeenCalledTimes(1);

    vi.setSystemTime(START.getTime() + REGISTRATION_NOTICE_COOLDOWN_MS + 1);
    await notify();
    expect(mailer.sendRegistrationNotice).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['a disabled account', () => addUser({ isActive: false })],
    ['an admin', () => addUser({}, 'JUNIOR_SUPER_ADMIN')],
    ['an unknown address', () => undefined],
  ])('does nothing for %s', async (_case, arrange) => {
    arrange();

    await notify();

    expect(mailer.sendRegistrationNotice).not.toHaveBeenCalled();
    expect(prisma.rows.auditLog).toEqual([]);
  });

  it.each([
    [
      'the mailer',
      () =>
        mailer.sendRegistrationNotice.mockRejectedValue(
          new TypeError(`rejected ${EMAIL}`),
        ),
    ],
    ['the database', () => (prisma.failNextWrite = 'auditLog')],
  ])('never rejects or logs the address when %s fails', async (_case, fail) => {
    const logError = vi
      .spyOn(Logger.prototype, 'error')
      .mockImplementation(() => undefined);
    addUser();
    fail();

    await expect(notify()).resolves.toBeUndefined();

    expect(logError).toHaveBeenCalledTimes(1);
    expect(String(logError.mock.calls[0][0])).not.toContain(EMAIL);
  });
});
