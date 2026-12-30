import { runCommand } from '../cli/run-command.js';
import { rotateMfaKeys } from './key-rotation.flow.js';
import { KeyRotationModule } from './key-rotation.module.js';
import { KeyRotationService } from './key-rotation.service.js';

/* Moves stored MFA secrets to the active key: npm run mfa:rotate-keys */
await runCommand({
  title: 'Re-encrypt CEYLORA MFA secrets with the active key',
  module: KeyRotationModule,
  run: (terminal, context, databaseName) =>
    rotateMfaKeys(terminal, context.get(KeyRotationService), databaseName),
});
