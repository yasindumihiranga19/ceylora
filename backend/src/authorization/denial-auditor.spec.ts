import type { ExecutionContext } from '@nestjs/common';
import type { AuditService } from '../audit/audit.service.js';
import { forbidden } from './authorization-errors.js';
import { DenialAuditor } from './denial-auditor.js';

class Routes {
  list() {}
}

const context = {
  getClass: () => Routes,
  getHandler: () => Reflect.get(Routes.prototype, 'list') as object,
  switchToHttp: () => ({
    getRequest: () => ({ ip: '203.0.113.9', get: () => 'agent' }),
  }),
} as unknown as ExecutionContext;

describe('DenialAuditor', () => {
  const audit = { recordDenial: vi.fn() };

  it('remembers a limited number of users, forgetting the oldest', async () => {
    const auditor = new DenialAuditor(audit as unknown as AuditService);
    const deny = (user: string) =>
      auditor.record(context, forbidden(user, 'ROLE_NOT_ALLOWED'));

    for (let i = 0; i <= 10_000; i++) await deny(`user-${i}`);
    audit.recordDenial.mockClear();
    await deny('user-10000');
    expect(audit.recordDenial).not.toHaveBeenCalled();
    await deny('user-0');

    expect(audit.recordDenial).toHaveBeenCalledExactlyOnceWith({
      action: 'AUTHORIZATION_DENIED',
      actorUserId: 'user-0',
      targetId: 'Routes.list',
      origin: { ipAddress: '203.0.113.9', userAgent: 'agent' },
      metadata: { reason: 'ROLE_NOT_ALLOWED', omitted: 0 },
    });
  });
});
