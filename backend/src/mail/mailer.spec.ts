import { Logger } from '@nestjs/common';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMailer, LoggingMailer } from './mailer.js';

const message = {
  to: 'nimal@ceylora.example',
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
    const logged = String(log.mock.calls[0][0]);
    expect(logged).toContain(message.verificationUrl);
    expect(logged).toContain('\nHello,\n');
    expect(logged).toContain('choose your password');
    expect(logged).toContain('did not register');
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

  describe('registration notice', () => {
    it('is saved without any link or token in development', async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ceylora-mail-'));
      try {
        const mailer = new LoggingMailer(true, directory);

        await mailer.sendRegistrationNotice({ to: message.to });

        const [name] = await readdir(directory);
        const text = await readFile(join(directory, name), 'utf8');
        expect(text).toContain('Forgot password');
        expect(text).not.toMatch(/https?:|token/i);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });
  });

  describe('admin invitations', () => {
    const invitation = {
      to: 'nimal@ceylora.example',
      acceptanceUrl: 'http://localhost:5173/admin/join#token=secret-token',
      expiresAt: new Date('2026-12-31T10:00:00.000Z'),
    };
    let outbox: string;

    beforeEach(async () => {
      outbox = await mkdtemp(join(tmpdir(), 'ceylora-mail-'));
    });
    afterEach(() => rm(outbox, { recursive: true }));

    it('saves the email to a file in development and never logs the link', async () => {
      await new LoggingMailer(true, outbox).sendAdminInvitation(invitation);

      const [file] = await readdir(outbox);
      const text = await readFile(join(outbox, file), 'utf8');
      expect(text).toContain(invitation.acceptanceUrl);
      expect(text).toContain('2026-12-31T10:00:00.000Z');
      expect(String(log.mock.calls)).toContain(file);
      expect(String(log.mock.calls)).not.toContain('secret-token');
    });

    it('neither saves nor logs the link outside development', async () => {
      await new LoggingMailer(false, outbox).sendAdminInvitation(invitation);

      expect(await readdir(outbox)).toEqual([]);
      expect(String(log.mock.calls)).not.toContain('secret-token');
    });

    it('treats admin sign-in links the same way', async () => {
      const link = {
        to: 'nimal@ceylora.example',
        linkUrl: 'http://localhost:5173/admin/link#token=secret-token',
        expiresAt: new Date('2026-12-31T10:00:00.000Z'),
      };
      await new LoggingMailer(false, outbox).sendAdminSignInLink(link);
      expect(await readdir(outbox)).toEqual([]);

      await new LoggingMailer(true, outbox).sendAdminSignInLink(link);
      const [file] = await readdir(outbox);
      const text = await readFile(join(outbox, file), 'utf8');
      expect(file).toMatch(/^admin-link-/);
      expect(text).toContain(link.linkUrl);
      expect(text).toContain('you still need your password and authenticator');
      expect(String(log.mock.calls)).not.toContain('secret-token');
    });

    it('treats password reset links the same way', async () => {
      const reset = {
        to: 'nimal@ceylora.example',
        firstName: 'Nimal',
        resetUrl: 'http://localhost:5173/reset-password#token=secret-token',
        expiresAt: new Date('2026-12-31T10:00:00.000Z'),
      };
      await new LoggingMailer(false, outbox).sendPasswordReset(reset);
      expect(await readdir(outbox)).toEqual([]);

      await new LoggingMailer(true, outbox).sendPasswordReset(reset);
      const [file] = await readdir(outbox);
      const text = await readFile(join(outbox, file), 'utf8');
      expect(file).toMatch(/^password-reset-/);
      expect(text).toContain(reset.resetUrl);
      expect(text).toContain('2026-12-31T10:00:00.000Z');
      expect(String(log.mock.calls)).not.toContain('secret-token');
    });

    it('saves a password notice with no link in it', async () => {
      await new LoggingMailer(true, outbox).sendPasswordChanged({
        to: 'nimal@ceylora.example',
        changedAt: new Date('2026-12-31T10:00:00.000Z'),
      });

      const [file] = await readdir(outbox);
      const text = await readFile(join(outbox, file), 'utf8');
      expect(file).toMatch(/^password-notice-/);
      expect(text).toContain('2026-12-31T10:00:00.000Z');
      expect(text).toContain('Forgot password');
      expect(text).not.toMatch(/https?:|token/);
    });

    it('fails if the email cannot be saved', async () => {
      const mailer = new LoggingMailer(true, join(outbox, 'bad\0path'));

      await expect(mailer.sendAdminInvitation(invitation)).rejects.toThrow();
    });

    it('is marked as not delivering', () => {
      expect(createMailer('development').delivers).toBe(false);
    });
  });
});
