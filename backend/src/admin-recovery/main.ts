import { runCommand } from '../cli/run-command.js';
import { recoverSeniorAdmin } from './recovery.flow.js';
import { RecoveryModule } from './recovery.module.js';
import { RecoveryService } from './recovery.service.js';

/* Replaces a Senior Admin's lost authenticator: npm run admin:recover */
await runCommand({
  title: 'Emergency recovery of a CEYLORA Senior Admin',
  module: RecoveryModule,
  run: (terminal, context, databaseName) =>
    recoverSeniorAdmin(terminal, context.get(RecoveryService), databaseName),
});
