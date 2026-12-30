import { runCommand } from '../cli/run-command.js';
import { issueRecoveryKey } from './recovery.flow.js';
import { RecoveryModule } from './recovery.module.js';
import { RecoveryService } from './recovery.service.js';

/* Prepares for an emergency recovery: npm run admin:recovery-key */
await runCommand({
  title: 'Create a CEYLORA Senior Admin recovery key',
  module: RecoveryModule,
  run: (terminal, context, databaseName) =>
    issueRecoveryKey(terminal, context.get(RecoveryService), databaseName),
});
