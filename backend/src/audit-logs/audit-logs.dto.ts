import { z } from 'zod';
import { AUDIT_ACTIONS, AUDIT_TARGET_TYPES } from '../audit/audit-events.js';
import { TARGET_ID_PATTERN } from '../audit/audit-sanitizer.js';
import { AuditResult } from '../generated/prisma/client.js';

/** Year 9999: later, and earlier than 1970, PostgreSQL may not accept. */
const MAX_TIME = Date.UTC(9999, 11, 31);
const isStorable = (time: Date): boolean =>
  time.getTime() >= 0 && time.getTime() <= MAX_TIME;

const time = (field: string) =>
  z.iso
    .datetime({
      offset: true,
      error: `${field} must be an ISO 8601 time with a time zone`,
    })
    .transform((value) => new Date(value))
    .refine(isStorable, { error: `${field} is out of range` });

/** Where a page ended: "<ms>.<id>" of its last record, encoded. */
export interface AuditCursor {
  createdAt: Date;
  id: string;
}

const CURSOR = /^(\d{1,15})\.([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/;

export const encodeCursor = ({ createdAt, id }: AuditCursor): string =>
  Buffer.from(`${createdAt.getTime()}.${id}`).toString('base64url');

const cursor = z
  .string()
  .max(100, { error: 'cursor is not valid' })
  .transform((value, ctx): AuditCursor => {
    const match = CURSOR.exec(Buffer.from(value, 'base64url').toString());
    const createdAt = new Date(Number(match?.[1]));
    if (match && isStorable(createdAt)) return { createdAt, id: match[2] };
    ctx.addIssue({ code: 'custom', message: 'cursor is not valid' });
    return z.NEVER;
  });

export const listAuditLogsSchema = z
  .strictObject({
    pageSize: z.coerce.number().int().min(1).max(100).default(20),
    cursor: cursor.optional(),
    actorUserId: z
      .uuid({ error: 'actorUserId must be a valid UUID' })
      .optional(),
    action: z.enum(AUDIT_ACTIONS).optional(),
    result: z.enum(AuditResult).optional(),
    targetType: z.enum(AUDIT_TARGET_TYPES).optional(),
    targetId: z
      .string()
      .regex(TARGET_ID_PATTERN, { error: 'targetId is not valid' })
      .optional(),
    /** Inclusive. */
    from: time('from').optional(),
    /** Exclusive. */
    to: time('to').optional(),
  })
  .refine(({ from, to }) => !from || !to || from < to, {
    path: ['from'],
    error: 'from must be before to',
  })
  // The index starts with the type.
  .refine(({ targetId, targetType }) => !targetId || targetType, {
    path: ['targetType'],
    error: 'targetType is required with targetId',
  });

export type ListAuditLogsDto = z.output<typeof listAuditLogsSchema>;
