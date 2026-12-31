import { z } from 'zod';
import type { AuditResult } from '../generated/prisma/client.js';

export type AuditTargetType = 'INVITATION' | 'USER' | 'ROUTE' | 'AUDIT_LOG';

interface EventDefinition {
  target: AuditTargetType;
  result: AuditResult;
  metadata: z.ZodObject;
}

// Metadata may hold only ids, counts, times and fixed words. Free text is not
// allowed: a field that cannot hold a secret cannot leak one.
const none = z.strictObject({});
const count = z.number().int().min(0);
const time = z.iso.datetime();

export const DENIAL_REASONS = [
  'ROLE_NOT_ALLOWED',
  'MFA_REQUIRED',
  'ACCOUNT_DISABLED',
  'NO_ROLE',
  'INVALID_POLICY',
] as const;

export const RECOVERY_DENIAL_REASONS = [
  'WRONG_PASSWORD',
  'NO_RECOVERY_KEY',
  'WRONG_RECOVERY_KEY',
  'WRONG_CODES',
] as const;

const keyVersions = z.strictObject({ fromVersion: count, toVersion: count });

/** Every event that can be recorded. Renaming one orphans its old records. */
export const AUDIT_EVENTS = {
  ADMIN_INVITATION_CREATED: {
    target: 'INVITATION',
    result: 'SUCCESS',
    metadata: z.strictObject({ expiresAt: time }),
  },
  ADMIN_INVITATION_RESENT: {
    target: 'INVITATION',
    result: 'SUCCESS',
    metadata: z.strictObject({ expiresAt: time }),
  },
  ADMIN_INVITATION_REVOKED: {
    target: 'INVITATION',
    result: 'SUCCESS',
    metadata: none,
  },
  /** The actor is the new account itself. */
  ADMIN_INVITATION_ACCEPTED: {
    target: 'INVITATION',
    result: 'SUCCESS',
    metadata: none,
  },
  ADMIN_MFA_ACTIVATED: { target: 'USER', result: 'SUCCESS', metadata: none },
  /** Enough consecutive MFA attempts to lock the account's MFA. */
  ADMIN_MFA_LIMIT_REACHED: {
    target: 'USER',
    result: 'DENIED',
    metadata: z.strictObject({ attempts: count }),
  },
  /** Signed in with a recovery code instead of the authenticator. */
  ADMIN_RECOVERY_CODE_USED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ remaining: count }),
  },
  ADMIN_RECOVERY_CODES_REGENERATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /**
   * An admin asked for an email that lets a new browser sign in. Anyone can ask
   * and nobody is signed in, so neither event has an actor. The id is part of
   * the link, but worthless without its signature.
   */
  ADMIN_SIGN_IN_LINK_REQUESTED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ linkId: z.uuid() }),
  },
  /** SignInLinkService relies on this record to refuse the link afterwards. */
  ADMIN_SIGN_IN_LINK_USED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ linkId: z.uuid() }),
  },
  ADMIN_ACCOUNT_ACTIVATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  ADMIN_ACCOUNT_DEACTIVATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  ADMIN_SESSIONS_REVOKED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  /** An attempt to change a protected senior admin. */
  ADMIN_ACCOUNT_CHANGE_DENIED: {
    target: 'USER',
    result: 'DENIED',
    metadata: z.strictObject({
      operation: z.enum(['ACTIVATE', 'DEACTIVATE', 'REVOKE_SESSIONS']),
    }),
  },
  CUSTOMER_ACCOUNT_ACTIVATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  CUSTOMER_ACCOUNT_DEACTIVATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  /** An admin opened a customer's details, with their contact details. */
  CUSTOMER_DETAILS_VIEWED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  CUSTOMER_SESSIONS_REVOKED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  /** By the signed-in customer, who proved the current password. */
  CUSTOMER_PASSWORD_CHANGED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  /** A wrong current password: perhaps a stolen session. */
  CUSTOMER_PASSWORD_CHANGE_DENIED: {
    target: 'USER',
    result: 'DENIED',
    metadata: none,
  },
  /** With an emailed link, which also sets the password: no actor. */
  CUSTOMER_EMAIL_VERIFIED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /** Someone registered an existing address. Anyone can, so there is no actor. */
  CUSTOMER_REGISTRATION_NOTICE_REQUESTED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /** A link was issued. Anyone can ask for one, so there is no actor. */
  CUSTOMER_PASSWORD_RESET_REQUESTED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /** With an emailed link, not signed in: no actor. */
  CUSTOMER_PASSWORD_RESET: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ sessionsRevoked: count }),
  },
  /** The first senior admin, created from the command line: no actor. */
  SENIOR_ADMIN_BOOTSTRAPPED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /** A new offline recovery key, proven with password and authenticator. */
  SENIOR_ADMIN_RECOVERY_KEY_ISSUED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: none,
  },
  /** Emergency recovery, from the command line: no actor. */
  SENIOR_ADMIN_RECOVERY_STARTED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({ caseId: z.uuid() }),
  },
  SENIOR_ADMIN_RECOVERY_DENIED: {
    target: 'USER',
    result: 'DENIED',
    metadata: z.strictObject({ reason: z.enum(RECOVERY_DENIAL_REASONS) }),
  },
  SENIOR_ADMIN_MFA_RECOVERED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: z.strictObject({
      caseId: z.uuid(),
      sessionsRevoked: count,
    }),
  },
  /** Key rotation, from the command line: no actor. */
  ADMIN_MFA_KEY_ROTATED: {
    target: 'USER',
    result: 'SUCCESS',
    metadata: keyVersions,
  },
  ADMIN_INVITATION_MFA_KEY_ROTATED: {
    target: 'INVITATION',
    result: 'SUCCESS',
    metadata: keyVersions,
  },
  /** A signed-in user was refused a route. `omitted` repeats were not recorded. */
  AUTHORIZATION_DENIED: {
    target: 'ROUTE',
    result: 'DENIED',
    metadata: z.strictObject({
      reason: z.enum(DENIAL_REASONS),
      omitted: count,
    }),
  },
  /** Retention, from the command line: no actor. */
  AUDIT_LOGS_PURGED: {
    target: 'AUDIT_LOG',
    result: 'SUCCESS',
    metadata: z.strictObject({ olderThan: time, deleted: count }),
  },
} as const satisfies Record<string, EventDefinition>;

export type AuditAction = keyof typeof AUDIT_EVENTS;
export type DenialReason = (typeof DENIAL_REASONS)[number];
export type RecoveryDenialReason = (typeof RECOVERY_DENIAL_REASONS)[number];

export const AUDIT_ACTIONS = Object.keys(AUDIT_EVENTS) as [
  AuditAction,
  ...AuditAction[],
];
export const AUDIT_TARGET_TYPES = [
  'INVITATION',
  'USER',
  'ROUTE',
  'AUDIT_LOG',
] as const satisfies AuditTargetType[];

/** Refusals: the only events that may be lost without failing a request. */
export type DeniedAction = {
  [A in AuditAction]: (typeof AUDIT_EVENTS)[A]['result'] extends 'DENIED'
    ? A
    : never;
}[AuditAction];

/** Where a request came from. Empty for commands. */
export interface RequestOrigin {
  ipAddress?: string;
  userAgent?: string;
}

/** The signed-in caller, from the verified request and never from its input. */
export interface AuditActor extends RequestOrigin {
  userId: string;
}

export type AuditEvent<A extends AuditAction = AuditAction> = {
  [K in A]: {
    action: K;
    /** Null only for events without a signed-in user, such as commands. */
    actorUserId: string | null;
    /** What was acted on: a row's id, or a route's name. */
    targetId: string | null;
    origin: RequestOrigin;
    metadata: z.input<(typeof AUDIT_EVENTS)[K]['metadata']>;
  };
}[A];

/** Checks stored metadata again on the way out: anything not allowed is dropped. */
export function readableMetadata(
  action: string,
  metadata: unknown,
): Record<string, unknown> {
  if (!Object.hasOwn(AUDIT_EVENTS, action)) return {};
  const { shape } = AUDIT_EVENTS[action as AuditAction].metadata;
  const result = z.object(shape).partial().safeParse(metadata);
  return result.success ? result.data : {};
}
