import { Logger } from '@nestjs/common';
import { createMailer, LoggingMailer } from './mailer.js';

const message = {
  to: 'nimal@ceylora.example',
  firstName: 'Nimal',
  verificationUrl:
    'http://localhost:5173/verify-email#token=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ',
};

describe('createMailer', () => {
  let log: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => undefined);
  });

  afterEach(() => {
    log.mockRestore();
  });

  it('refuses to create a mailer in production', () => {
    expect(() => createMailer('production')).toThrow(
      /No email provider is configured/,
    );
  });

  it('logs the verification link in development', async () => {
    const mailer = createMailer('development');

    expect(mailer).toBeInstanceOf(LoggingMailer);
    await mailer.sendEmailVerification(message);
    expect(log).toHaveBeenCalledWith(
      `Email verification for ${message.to}: ${message.verificationUrl}`,
    );
  });

  it('does not log the link outside development', async () => {
    const mailer = createMailer('test');

    await mailer.sendEmailVerification(message);

    const logged = log.mock.calls
      .map((call: unknown[]) => String(call[0]))
      .join('\n');
    expect(logged).toContain(message.to);
    expect(logged).not.toContain('#token=');
  });
});
