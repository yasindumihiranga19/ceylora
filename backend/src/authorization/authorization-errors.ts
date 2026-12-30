import {
  ForbiddenException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';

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

export const accountDisabled = () =>
  new ForbiddenException({
    statusCode: 403,
    error: 'Forbidden',
    code: 'ACCOUNT_DISABLED',
    message: 'This account has been disabled',
  });

export const forbidden = () =>
  new ForbiddenException({
    statusCode: 403,
    error: 'Forbidden',
    code: 'FORBIDDEN',
    message: 'You do not have access to this resource',
  });

/** An admin on a session that was not started with MFA. */
export const mfaRequired = () =>
  new ForbiddenException({
    statusCode: 403,
    error: 'Forbidden',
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
