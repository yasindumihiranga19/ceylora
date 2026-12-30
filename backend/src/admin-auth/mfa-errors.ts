import {
  ConflictException,
  HttpException,
  HttpStatus,
  UnauthorizedException,
} from '@nestjs/common';

/** Unknown, expired or already used login challenge. */
export const invalidChallenge = () =>
  new UnauthorizedException({
    statusCode: 401,
    error: 'Unauthorized',
    code: 'INVALID_CHALLENGE',
    message: 'This sign-in attempt has expired, please sign in again',
  });

/** One error for wrong, expired, replayed, used and revoked codes. */
export const invalidMfaCode = () =>
  new UnauthorizedException({
    statusCode: 401,
    error: 'Unauthorized',
    code: 'INVALID_MFA_CODE',
    message: 'Invalid or expired code',
  });

export const mfaLocked = () =>
  new HttpException(
    {
      statusCode: 429,
      error: 'Too Many Requests',
      code: 'MFA_LOCKED',
      message: 'Too many failed codes, please try again later',
    },
    HttpStatus.TOO_MANY_REQUESTS,
  );

export const mfaNotEnrolled = () =>
  new ConflictException({
    statusCode: 409,
    error: 'Conflict',
    code: 'MFA_NOT_ENROLLED',
    message: 'Set up an authenticator app first',
  });

export const mfaAlreadyEnrolled = () =>
  new ConflictException({
    statusCode: 409,
    error: 'Conflict',
    code: 'MFA_ALREADY_ENROLLED',
    message: 'An authenticator app is already set up',
  });
