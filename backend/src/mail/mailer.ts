import { Logger } from '@nestjs/common';
import type { Env } from '../config/env.schema.js';

export interface EmailVerificationMessage {
  to: string;
  firstName: string;
  verificationUrl: string;
}

/**
 * Sends transactional email. Code depends on this abstraction only; adding a
 * real provider means implementing it and binding it in MailModule.
 */
export abstract class Mailer {
  abstract sendEmailVerification(
    message: EmailVerificationMessage,
  ): Promise<void>;
}

/**
 * Stand-in for a real provider outside production: writes the email to the
 * log instead of sending it. The link (which contains the token) is logged in
 * development only.
 */
export class LoggingMailer extends Mailer {
  private readonly logger = new Logger(LoggingMailer.name);

  constructor(private readonly includeLinks: boolean) {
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
}

/** Chooses the mailer for the environment; production has none yet. */
export function createMailer(nodeEnv: Env['NODE_ENV']): Mailer {
  if (nodeEnv === 'production') {
    throw new Error(
      'No email provider is configured: production cannot start until a Mailer implementation is bound in MailModule.',
    );
  }
  return new LoggingMailer(nodeEnv === 'development');
}
