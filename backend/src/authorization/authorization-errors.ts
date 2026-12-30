import {
  ForbiddenException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import type { DenialReason } from '../audit/audit-events.js';

/** A known user was refused. The extra fields are for the audit log only. */
export class AccessDenied extends ForbiddenException {
  constructor(
    readonly userId: string,
    readonly reason: DenialReason,
    { code, message }: { code: string; message: string },
  ) {
    super({ statusCode: 403, error: 'Forbidden', code, message });
  }
}

// Fixed messages: nothing about the token, the user or the database leaks.

/** Missing, malformed, invalid or expired credentials. */
export const unauthorized = () =>
  new UnauthorizedException({
    statusCode: 401,
    error: 'Unauthorized',
    code: 'UNAUTHORIZED',
    message: 'Authentication is required',
  });

export const sessionRevoked = () =>
  new UnauthorizedException({
    statusCode: 401,
    error: 'Unauthorized',
    code: 'SESSION_REVOKED',
    message: 'This session has been revoked',
  });

export const accountDisabled = (userId: string) =>
  new AccessDenied(userId, 'ACCOUNT_DISABLED', {
    code: 'ACCOUNT_DISABLED',
    message: 'This account has been disabled',
  });

export const forbidden = (userId: string, reason: DenialReason) =>
  new AccessDenied(userId, reason, {
    code: 'FORBIDDEN',
    message: 'You do not have access to this resource',
  });

/** An admin on a session that was not started with MFA. */
export const mfaRequired = (userId: string) =>
  new AccessDenied(userId, 'MFA_REQUIRED', {
    code: 'MFA_REQUIRED',
    message: 'Sign in with multi-factor authentication to continue',
  });

export const serviceUnavailable = () =>
  new ServiceUnavailableException({
    statusCode: 503,
    error: 'Service Unavailable',
    code: 'SERVICE_UNAVAILABLE',
    message: 'The service is temporarily unavailable',
  });
