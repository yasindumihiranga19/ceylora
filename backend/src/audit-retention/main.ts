import { runCommand } from '../cli/run-command.js';
import { purgeExpiredAuditLogs } from './retention.flow.js';
import { RetentionModule } from './retention.module.js';
import { RetentionService } from './retention.service.js';

/* Deletes audit records older than six months: npm run audit:purge */
await runCommand({
  title: 'Delete CEYLORA audit records older than six months',
  module: RetentionModule,
  run: (terminal, context, databaseName) =>
    purgeExpiredAuditLogs(
      terminal,
      context.get(RetentionService),
      databaseName,
    ),
});
