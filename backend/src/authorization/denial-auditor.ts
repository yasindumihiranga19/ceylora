import { type ExecutionContext, Injectable } from '@nestjs/common';
import type { Request } from 'express';
import { AuditService } from '../audit/audit.service.js';
import type { AccessDenied } from './authorization-errors.js';

/** One record per user, route and reason in this time. */
export const DENIAL_WINDOW_MS = 60_000;
const MAX_TRACKED = 10_000;

interface Window {
  endsAt: number;
  omitted: number;
}

/**
 * Records refused access by signed-in users. Repeats are counted, not
 * recorded, so a client retrying in a loop cannot flood the audit log.
 * Requests without a valid token are not recorded: there is no one to name.
 */
@Injectable()
export class DenialAuditor {
  /** In memory, so windows are per process, like the rate limits. */
  private readonly windows = new Map<string, Window>();

  constructor(private readonly audit: AuditService) {}

  /** Never rejects: the caller goes on to refuse the request. */
  async record(context: ExecutionContext, denied: AccessDenied): Promise<void> {
    // The route's name in the code, never the URL, which can hold anything.
    const route = `${context.getClass().name}.${context.getHandler().name}`;
    const { userId, reason } = denied;
    const omitted = this.open(`${userId} ${route} ${reason}`, Date.now());
    if (omitted === null) return;

    const request = context.switchToHttp().getRequest<Request>();
    await this.audit.recordDenial({
      action: 'AUTHORIZATION_DENIED',
      actorUserId: userId,
      targetId: route,
      origin: { ipAddress: request.ip, userAgent: request.get('user-agent') },
      metadata: { reason, omitted },
    });
  }

  /**
   * Starts a window and returns how many repeats the last one omitted, or
   * null if a window is already open.
   */
  private open(key: string, now: number): number | null {
    const current = this.windows.get(key);
    if (current && current.endsAt > now) {
      current.omitted++;
      return null;
    }
    // Re-inserting keeps the map ordered by age, so the oldest is first.
    this.windows.delete(key);
    if (this.windows.size >= MAX_TRACKED) {
      const [oldest] = this.windows.keys();
      this.windows.delete(oldest);
    }
    this.windows.set(key, { endsAt: now + DENIAL_WINDOW_MS, omitted: 0 });
    return current?.omitted ?? 0;
  }
}
