import { toString as renderQrCode } from 'qrcode';
import type { z } from 'zod';
import { totpCodeField } from '../admin-auth/dto/mfa.dto.js';
import {
  emailField,
  firstNameField,
  lastNameField,
  newPasswordField,
} from '../auth/dto/fields.js';
import { CommandError } from '../cli/command.js';
import { CancelledError, type Terminal } from '../cli/terminal.js';
import type {
  BootstrapService,
  PendingSeniorAdmin,
} from './bootstrap.service.js';

export const MAX_CODE_ATTEMPTS = 5;

export async function createFirstSeniorAdmin(
  terminal: Terminal,
  service: BootstrapService,
  databaseName: string,
): Promise<void> {
  await service.assertDatabase(databaseName);
  await service.assertNoSeniorAdmin();

  const email = await askValid(terminal, 'Email: ', emailField());
  await service.assertEmailFree(email);
  const firstName = await askValid(terminal, 'First name: ', firstNameField());
  const lastName = await askValid(
    terminal,
    'Last name (optional): ',
    lastNameField(),
  );
  const password = await askNewPassword(terminal);

  terminal.write(
    `\nSenior Admin: ${[firstName, lastName].filter(Boolean).join(' ')} <${email}>`,
  );
  terminal.write('No verification email is sent, so check the address.');
  const answer = await terminal.ask('Is this correct? Type "yes": ');
  if (answer.trim().toLowerCase() !== 'yes') {
    throw new CommandError('Not confirmed.');
  }

  const pending = await service.prepare({
    email,
    firstName,
    lastName,
    password,
  });
  terminal.write('\nScan this with your authenticator app:\n');
  terminal.write(
    await renderQrCode(pending.setup.otpauthUri, {
      type: 'terminal',
      small: true,
    }),
  );
  terminal.write(`Or type this key: ${pending.setup.manualEntryKey}\n`);
  const recoveryCodes = await confirmCode(terminal, service, pending);

  terminal.clear();
  terminal.write(`Senior Admin ${email} was created, with MFA on.\n`);
  terminal.write(
    'Recovery codes. Each works once, and they are shown only now:',
  );
  for (const code of recoveryCodes) terminal.write(`  ${code}`);
  try {
    await terminal.ask('\nStore them safely, then press Enter to clear them: ');
  } catch (error) {
    // The account exists by now, so this is not a cancellation.
    if (!(error instanceof CancelledError)) throw error;
  }
  terminal.clear();
  terminal.write(
    'Done. Sign in with your password and the next code your app shows.',
  );
}

async function confirmCode(
  terminal: Terminal,
  service: BootstrapService,
  pending: PendingSeniorAdmin,
): Promise<string[]> {
  for (let attempt = 0; attempt < MAX_CODE_ATTEMPTS; attempt++) {
    const code = await askValid(terminal, '6-digit code: ', totpCodeField);
    const recoveryCodes = await service.complete(pending, code);
    if (recoveryCodes) return recoveryCodes;
    terminal.write(
      "That code is not correct. Check this computer's and your phone's clocks.",
    );
  }
  throw new CommandError('Too many wrong codes.');
}

async function askNewPassword(terminal: Terminal): Promise<string> {
  for (;;) {
    const password = await askValid(
      terminal,
      'Password (not shown): ',
      newPasswordField(),
      true,
    );
    if ((await terminal.askHidden('Repeat the password: ')) === password) {
      return password;
    }
    terminal.write('The passwords do not match.');
  }
}

/** Asks again until the answer passes the same rules as the API. */
async function askValid<TSchema extends z.ZodType>(
  terminal: Terminal,
  question: string,
  schema: TSchema,
  hidden = false,
): Promise<z.output<TSchema>> {
  for (;;) {
    const answer = hidden
      ? await terminal.askHidden(question)
      : await terminal.ask(question);
    const result = schema.safeParse(answer);
    if (result.success) return result.data;
    // Messages name the rule, never the value.
    for (const { message } of result.error.issues) terminal.write(message);
  }
}
