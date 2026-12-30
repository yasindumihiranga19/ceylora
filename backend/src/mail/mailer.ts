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
}

/** Where development emails are written, relative to the working directory. Git-ignored. */
export const DEV_OUTBOX = '.dev-mail';

/**
 * Stand-in for a real provider outside production: writes the email to the
 * log instead of sending it. The verification link (which contains the token)
 * is logged in development only. An invitation link opens an admin account, so
 * it is never logged: in development the email is saved to a local file.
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

  async sendAdminInvitation(message: AdminInvitationMessage): Promise<void> {
    if (!this.includeLinks) {
      this.logger.log(`Admin invitation for ${message.to} (link not logged)`);
      return;
    }
    await mkdir(this.outbox, { recursive: true });
    const file = join(this.outbox, `admin-invitation-${randomUUID()}.txt`);
    await writeFile(file, adminInvitationText(message), { mode: 0o600 });
    this.logger.log(`Admin invitation for ${message.to} saved to ${file}`);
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

/** Chooses the mailer for the environment; production has none yet. */
export function createMailer(nodeEnv: Env['NODE_ENV']): Mailer {
  if (nodeEnv === 'production') {
    throw new Error(
      'No email provider is configured: production cannot start until a Mailer implementation is bound in MailModule.',
    );
  }
  return new LoggingMailer(nodeEnv === 'development');
}
