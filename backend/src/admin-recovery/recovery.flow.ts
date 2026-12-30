import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { totpCodeField } from '../admin-auth/dto/mfa.dto.js';
import {
  normalizeRecoveryCode,
  RECOVERY_KEY_PATTERN,
} from '../admin-auth/recovery-codes.js';
import { loginSchema } from '../auth/dto/login.dto.js';
import { CommandError } from '../cli/command.js';
import {
  askValid,
  showAuthenticatorSetup,
  showRecoveryCodes,
  showRecoveryKey,
} from '../cli/prompts.js';
import type { Terminal } from '../cli/terminal.js';
import type { RecoveryService } from './recovery.service.js';

export const MAX_CODE_ATTEMPTS = 5;

const { email: emailRule, password: passwordRule } = loginSchema.shape;
const recoveryKeyRule = z
  .string()
  .transform(normalizeRecoveryCode)
  .pipe(
    z.string().regex(RECOVERY_KEY_PATTERN, {
      error: 'A recovery key has 32 letters and digits',
    }),
  );

/** Prepares for an emergency, while the Senior Admin can still sign in. */
export async function issueRecoveryKey(
  terminal: Terminal,
  service: RecoveryService,
  databaseName: string,
): Promise<void> {
  await service.assertDatabase(databaseName);
  await service.assertDatabaseOwner();

  terminal.write(
    '\nThe key will allow your authenticator to be replaced if you lose it.',
  );
  terminal.write('A key you created earlier stops working.');
  const { userId } = await signIn(terminal, service);
  const recoveryKey = await untilCorrect(
    terminal,
    '6-digit code from your authenticator: ',
    (code) => service.issueKey(userId, code),
  );
  if (!recoveryKey) throw new CommandError('Too many wrong codes.');
  await showRecoveryKey(terminal, recoveryKey);
}

/** Replaces the authenticator of a Senior Admin who can no longer sign in. */
export async function recoverSeniorAdmin(
  terminal: Terminal,
  service: RecoveryService,
  databaseName: string,
): Promise<void> {
  await service.assertDatabase(databaseName);
  await service.assertDatabaseOwner();

  terminal.write(
    '\nOnly for a Senior Admin who lost their authenticator and is present.',
  );
  terminal.write('Follow docs/senior-admin-recovery.md.');
  await confirmWrittenRecord(terminal);
  const caseId = randomUUID();
  terminal.write(`\nCase number: ${caseId}`);
  terminal.write('Write it on the record before you continue.');

  const { userId, email } = await signIn(terminal, service);
  const recoveryKey = await askValid(
    terminal,
    'Offline recovery key (not shown): ',
    recoveryKeyRule,
    true,
  );
  const pending = await service.begin(caseId, userId, email, recoveryKey);
  if (!pending) {
    throw new CommandError(
      'This is not the current recovery key of this account. Nothing was changed.',
    );
  }

  await showAuthenticatorSetup(terminal, pending.setup);
  const result = await untilCorrect(
    terminal,
    '6-digit code from the new authenticator: ',
    (code) => service.complete(pending, code),
  );
  if (!result) {
    await service.recordDenial(userId, 'WRONG_CODES');
    throw new CommandError('Too many wrong codes. Nothing was changed.');
  }

  await showRecoveryCodes(
    terminal,
    `${email} has a new authenticator. The old one, its recovery codes and all sessions no longer work.\nCase number: ${caseId}`,
    result.recoveryCodes,
  );
  await showRecoveryKey(terminal, result.recoveryKey);
}

/** A reminder for an honest operator. It proves nothing: the key does. */
async function confirmWrittenRecord(terminal: Terminal): Promise<void> {
  const answer = await terminal.ask(
    'Is the identity check done and written down? Type "yes": ',
  );
  if (answer.trim().toLowerCase() !== 'yes') {
    throw new CommandError('Not confirmed. Nothing was changed.');
  }
}

async function signIn(terminal: Terminal, service: RecoveryService) {
  const email = await askValid(terminal, '\nSenior Admin email: ', emailRule);
  const password = await askValid(
    terminal,
    'Password (not shown): ',
    passwordRule,
    true,
  );
  const userId = await service.authenticate(email, password);
  if (userId) return { userId, email };
  throw new CommandError(
    'Not an active Senior Admin with MFA, or a wrong password.',
  );
}

async function untilCorrect<T>(
  terminal: Terminal,
  question: string,
  attempt: (code: string) => Promise<T | null>,
): Promise<T | null> {
  for (let tries = 0; tries < MAX_CODE_ATTEMPTS; tries++) {
    const result = await attempt(
      await askValid(terminal, question, totpCodeField),
    );
    if (result) return result;
    terminal.write(
      "That code is not correct. Wait for the next one, and check this computer's and the phone's clocks.",
    );
  }
  return null;
}
