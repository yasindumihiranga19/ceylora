import { runCommand } from '../cli/run-command.js';
import { createFirstSeniorAdmin } from './bootstrap.flow.js';
import { BootstrapModule } from './bootstrap.module.js';
import { BootstrapService } from './bootstrap.service.js';

/* Creates the first Senior Admin: npm run admin:bootstrap */
await runCommand({
  title: 'Create the first CEYLORA Senior Admin',
  module: BootstrapModule,
  run: (terminal, context, databaseName) =>
    createFirstSeniorAdmin(
      terminal,
      context.get(BootstrapService),
      databaseName,
    ),
});
