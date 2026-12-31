import { Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Env } from '../config/env.schema.js';

/**
 * No name: anyone can register any address, so a name given then is a
 * stranger's text in someone else's inbox. The same holds for password resets.
 * A provider must send the text below, or say the same without adding input.
 */
export interface EmailVerificationMessage {
  to: string;
  /** Contains the verification token: never log it outside development. */
  verificationUrl: string;
}

export interface AdminInvitationMessage {
  to: string;
  /** Contains the invitation token: never log it. */
  acceptanceUrl: string;
  expiresAt: Date;
}

export interface AdminSignInLinkMessage {
  to: string;
  /** Contains the link's token: never log it. */
  linkUrl: string;
  expiresAt: Date;
}

export interface PasswordResetMessage {
  to: string;
  /** Contains the reset token: never log it. */
  resetUrl: string;
  expiresAt: Date;
}

/** Deliberately nothing secret: no link, token, password or name. */
export interface PasswordChangedMessage {
  to: string;
  changedAt: Date;
}

/** To an existing account. Deliberately no link, token or name. */
export interface RegistrationNoticeMessage {
  to: string;
}

/**
 * Sends transactional email. Code depends on this abstraction only; adding a
 * real provider means implementing it and binding it in MailModule. Each
 * method must reject if the provider did not accept the email.
 */
export abstract class Mailer {
  /** False for stand-ins, so a caller never reports an email that no one gets. */
  abstract readonly delivers: boolean;

  abstract sendEmailVerification(
    message: EmailVerificationMessage,
  ): Promise<void>;

  abstract sendAdminInvitation(message: AdminInvitationMessage): Promise<void>;

  abstract sendAdminSignInLink(message: AdminSignInLinkMessage): Promise<void>;

  abstract sendPasswordReset(message: PasswordResetMessage): Promise<void>;

  abstract sendPasswordChanged(message: PasswordChangedMessage): Promise<void>;

  abstract sendRegistrationNotice(
    message: RegistrationNoticeMessage,
  ): Promise<void>;
}

/** Where development emails are written, relative to the working directory. Git-ignored. */
export const DEV_OUTBOX = '.dev-mail';

/**
 * Stand-in for a real provider outside production: writes the email to the
 * log instead of sending it. The verification link (which contains the token)
 * is logged in development only. Invitation and password reset links open an
 * account, so they are never logged: in development the email is saved to a
 * local file.
 */
export class LoggingMailer extends Mailer {
  readonly delivers = false;
  private readonly logger = new Logger(LoggingMailer.name);

  constructor(
    private readonly includeLinks: boolean,
    private readonly outbox = DEV_OUTBOX,
  ) {
    super();
  }

  sendEmailVerification(message: EmailVerificationMessage): Promise<void> {
    this.logger.log(
      this.includeLinks
        ? `Email verification for ${message.to}:\n${emailVerificationText(message)}`
        : `Email verification for ${message.to} (link not logged)`,
    );
    return Promise.resolve();
  }

  sendAdminInvitation(message: AdminInvitationMessage): Promise<void> {
    return this.save(
      'Admin invitation',
      message.to,
      adminInvitationText(message),
    );
  }

  sendAdminSignInLink(message: AdminSignInLinkMessage): Promise<void> {
    return this.save('Admin link', message.to, adminSignInLinkText(message));
  }

  sendPasswordReset(message: PasswordResetMessage): Promise<void> {
    return this.save('Password reset', message.to, passwordResetText(message));
  }

  sendPasswordChanged(message: PasswordChangedMessage): Promise<void> {
    return this.save(
      'Password notice',
      message.to,
      passwordChangedText(message),
    );
  }

  sendRegistrationNotice(message: RegistrationNoticeMessage): Promise<void> {
    return this.save(
      'Registration notice',
      message.to,
      registrationNoticeText(message),
    );
  }

  private async save(kind: string, to: string, text: string): Promise<void> {
    if (!this.includeLinks) {
      this.logger.log(`${kind} for ${to} (link not logged)`);
      return;
    }
    await mkdir(this.outbox, { recursive: true });
    const name = kind.toLowerCase().replace(' ', '-');
    const file = join(this.outbox, `${name}-${randomUUID()}.txt`);
    await writeFile(file, text, { mode: 0o600 });
    this.logger.log(`${kind} for ${to} saved to ${file}`);
  }
}

/** Plain text, like every email here: nothing in it is read as HTML. */
const emailVerificationText = (message: EmailVerificationMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Verify your CEYLORA email address',
    '',
    'Hello,',
    'Open this link to verify your email address and choose your password:',
    '',
    message.verificationUrl,
    '',
    'The link works once and expires after 24 hours.',
    'If you did not register, you can ignore this email.',
    '',
  ].join('\n');

const adminInvitationText = (message: AdminInvitationMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Your CEYLORA admin invitation',
    '',
    'You have been invited to become a CEYLORA administrator.',
    'Open this link to choose a password and set up your authenticator app:',
    '',
    message.acceptanceUrl,
    '',
    `The link works once and expires at ${message.expiresAt.toISOString()}.`,
    'If you did not expect this email, you can ignore it.',
    '',
  ].join('\n');

const adminSignInLinkText = (message: AdminSignInLinkMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Continue signing in to CEYLORA admin',
    '',
    'Hello,',
    'Open this link in the browser where you want to sign in:',
    '',
    message.linkUrl,
    '',
    'It does not sign you in: you still need your password and authenticator.',
    `The link works once and expires at ${message.expiresAt.toISOString()}.`,
    'If you did not ask for this, do not open it. Someone may be trying to',
    'sign in as you, but this email alone does not give them access.',
    '',
  ].join('\n');

const passwordResetText = (message: PasswordResetMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Reset your CEYLORA password',
    '',
    'Hello,',
    'Open this link to choose a new password:',
    '',
    message.resetUrl,
    '',
    `The link works once and expires at ${message.expiresAt.toISOString()}.`,
    'If you did not ask for this, you can ignore it: your password is unchanged.',
    '',
  ].join('\n');

const passwordChangedText = (message: PasswordChangedMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Your CEYLORA password was changed',
    '',
    `Your CEYLORA password was changed at ${message.changedAt.toISOString()}.`,
    'If you made this change, you can ignore this email.',
    'If you did not, use "Forgot password" on the sign-in page at once.',
    '',
  ].join('\n');

const registrationNoticeText = (message: RegistrationNoticeMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Your CEYLORA account',
    '',
    'Someone tried to create a CEYLORA account with this email address,',
    'which already has one. Nothing about your account has changed.',
    'If it was you, sign in, or use "Forgot password" on the sign-in page.',
    'If it was not you, you can ignore this email.',
    '',
  ].join('\n');

/** Chooses the mailer for the environment; production has none yet. */
export function createMailer(nodeEnv: Env['NODE_ENV']): Mailer {
  if (nodeEnv === 'production') {
    throw new Error(
      'No email provider is configured: production cannot start until a Mailer implementation is bound in MailModule.',
    );
  }
  return new LoggingMailer(nodeEnv === 'development');
}
