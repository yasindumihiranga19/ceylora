import {
  BadRequestException,
  ConflictException,
  NotFoundException,
} from '@nestjs/common';

const conflict = (code: string, message: string) =>
  new ConflictException({ statusCode: 409, error: 'Conflict', code, message });

export const invitationNotFound = () =>
  new NotFoundException({
    statusCode: 404,
    error: 'Not Found',
    code: 'INVITATION_NOT_FOUND',
    message: 'Invitation not found',
  });

export const invitationAlreadyPending = () =>
  conflict(
    'INVITATION_ALREADY_PENDING',
    'This email already has a pending invitation: resend or revoke it instead',
  );

/** Accounts are never converted: not customers, and not existing admins. */
export const emailAlreadyRegistered = () =>
  conflict(
    'EMAIL_ALREADY_REGISTERED',
    'An account with this email already exists',
  );

/** Accepted or revoked: final. */
export const invitationNotPending = () =>
  conflict(
    'INVITATION_NOT_PENDING',
    'This invitation is no longer pending: create a new one instead',
  );

export const invitationExpired = () =>
  conflict(
    'INVITATION_EXPIRED',
    'This invitation has expired: create a new one instead',
  );

/** Another request resent, revoked or accepted it a moment ago. */
export const invitationChanged = () =>
  conflict(
    'INVITATION_CHANGED',
    'This invitation was just changed by another request, please try again',
  );

/** One error for unknown, replaced, expired, revoked and accepted links. */
export const invalidInvitation = () =>
  new BadRequestException({
    statusCode: 400,
    error: 'Bad Request',
    code: 'INVALID_INVITATION',
    message: 'This invitation link is invalid or has expired',
  });

export const invitationNotStarted = () =>
  conflict(
    'INVITATION_NOT_STARTED',
    'Choose a password and set up an authenticator app first',
  );
