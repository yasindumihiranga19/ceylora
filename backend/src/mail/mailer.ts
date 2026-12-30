import { Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Env } from '../config/env.schema.js';

export interface EmailVerificationMessage {
  to: string;
  firstName: string;
  verificationUrl: string;
}

export interface AdminInvitationMessage {
  to: string;
  /** Contains the invitation token: never log it. */
  acceptanceUrl: string;
  expiresAt: Date;
}

export interface PasswordResetMessage {
  to: string;
  firstName: string;
  /** Contains the reset token: never log it. */
  resetUrl: string;
  expiresAt: Date;
}

/** Deliberately nothing secret: no link, token, password or name. */
export interface PasswordChangedMessage {
  to: string;
  changedAt: Date;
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

  abstract sendPasswordReset(message: PasswordResetMessage): Promise<void>;

  abstract sendPasswordChanged(message: PasswordChangedMessage): Promise<void>;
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
        ? `Email verification for ${message.to}: ${message.verificationUrl}`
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

const passwordResetText = (message: PasswordResetMessage): string =>
  [
    `To: ${message.to}`,
    'Subject: Reset your CEYLORA password',
    '',
    `Hello ${message.firstName},`,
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

/** Chooses the mailer for the environment; production has none yet. */
export function createMailer(nodeEnv: Env['NODE_ENV']): Mailer {
  if (nodeEnv === 'production') {
    throw new Error(
      'No email provider is configured: production cannot start until a Mailer implementation is bound in MailModule.',
    );
  }
  return new LoggingMailer(nodeEnv === 'development');
}
