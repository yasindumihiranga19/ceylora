import { CommandError } from '../cli/command.js';
import type { Terminal } from '../cli/terminal.js';
import type { RetentionService } from './retention.service.js';

export async function purgeExpiredAuditLogs(
  terminal: Terminal,
  service: RetentionService,
  databaseName: string,
): Promise<void> {
  await service.assertDatabase(databaseName);
  const { cutoff, expired } = await service.preview();

  terminal.write(`\nRecords from before ${cutoff.toISOString()}: ${expired}`);
  if (expired === 0) {
    terminal.write('Nothing is older than six months, so nothing to delete.');
    return;
  }
  terminal.write('Deleting them cannot be undone. Back up the database first.');
  const typed = await terminal.ask('Type that number to delete them: ');
  if (typed.trim() !== String(expired)) {
    throw new CommandError('The number does not match. Nothing was deleted.');
  }
  terminal.write(`Deleted ${await service.purge(cutoff)} records.`);
}
