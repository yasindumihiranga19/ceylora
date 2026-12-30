import { toString as renderQrCode } from 'qrcode';
import type { z } from 'zod';
import { CancelledError, type Terminal } from './terminal.js';

/** Asks again until the answer passes the same rules as the API. */
export async function askValid<TSchema extends z.ZodType>(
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

export async function showAuthenticatorSetup(
  terminal: Terminal,
  setup: { otpauthUri: string; manualEntryKey: string },
): Promise<void> {
  terminal.write('\nScan this with your authenticator app:\n');
  terminal.write(
    await renderQrCode(setup.otpauthUri, { type: 'terminal', small: true }),
  );
  terminal.write(`Or type this key: ${setup.manualEntryKey}\n`);
}

/** Shows new codes once, then clears them from the screen. */
export async function showRecoveryCodes(
  terminal: Terminal,
  headline: string,
  codes: string[],
): Promise<void> {
  terminal.clear();
  terminal.write(`${headline}\n`);
  terminal.write(
    'Recovery codes. Each works once, and they are shown only now:',
  );
  for (const code of codes) terminal.write(`  ${code}`);
  await waitThenClear(
    terminal,
    '\nStore them safely, then press Enter to clear them: ',
  );
  terminal.write(
    'Done. Sign in with your password and the next code your app shows.',
  );
}

/** Shows a new recovery key once, then clears it from the screen. */
export async function showRecoveryKey(
  terminal: Terminal,
  recoveryKey: string,
): Promise<void> {
  terminal.write('\nNew offline recovery key, shown only now:');
  terminal.write(`  ${recoveryKey}`);
  terminal.write(
    'Write it on paper. Keep it offline, apart from your password and phone.',
  );
  await waitThenClear(
    terminal,
    '\nCheck what you wrote, then press Enter to clear it: ',
  );
  terminal.write('Done. Any earlier recovery key no longer works.');
}

async function waitThenClear(
  terminal: Terminal,
  question: string,
): Promise<void> {
  try {
    await terminal.ask(question);
  } catch (error) {
    // Everything is saved by now, so this is not a cancellation.
    if (!(error instanceof CancelledError)) throw error;
  }
  terminal.clear();
}
