import { CommandError } from '../cli/command.js';
import type { Terminal } from '../cli/terminal.js';
import type {
  KeyRotationService,
  RotationStatus,
} from './key-rotation.service.js';

export async function rotateMfaKeys(
  terminal: Terminal,
  service: KeyRotationService,
  databaseName: string,
): Promise<void> {
  await service.assertDatabase(databaseName);
  const before = await service.inspect();
  report(terminal, before);
  assertReadable(before, 'Nothing was changed.');

  if (before.outdated > 0) {
    terminal.write(
      `\n${before.outdated} records will be re-encrypted with ${before.activeVersion}.`,
    );
    terminal.write(
      'First back up the database, and check that every running server has this key.',
    );
    const typed = await terminal.ask('Type that number to continue: ');
    if (typed.trim() !== String(before.outdated)) {
      throw new CommandError('The number does not match. Nothing was changed.');
    }
    terminal.write(`Re-encrypted ${await service.rotate()} records.`);

    const after = await service.inspect();
    report(terminal, after);
    assertReadable(after, 'Keep every key and see docs/mfa-key-rotation.md.');
    if (after.outdated > 0) {
      throw new CommandError(
        `${after.outdated} records still use another key. Run this command again.`,
      );
    }
  }
  terminal.write(
    `\nVerified: every record decrypts with ${before.activeVersion}.`,
  );
  terminal.write(
    'Before removing an older key, follow the steps in docs/mfa-key-rotation.md.',
  );
}

function report(terminal: Terminal, status: RotationStatus): void {
  terminal.write(`\nActive key: ${status.activeVersion}`);
  const versions = Object.entries(status.byVersion);
  if (versions.length === 0) terminal.write('No records are stored.');
  for (const [version, count] of versions) {
    terminal.write(`  ${version}: ${count} records`);
  }
}

function assertReadable({ unreadable }: RotationStatus, advice: string): void {
  if (unreadable.length === 0) return;
  throw new CommandError(
    `${unreadable.length} records cannot be decrypted with the configured keys:\n  ${unreadable.join('\n  ')}\n${advice}`,
  );
}
