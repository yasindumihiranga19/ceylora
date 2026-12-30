import { totpCode, totpStepAt } from '../../src/admin-auth/totp.js';
import { decodeBase32 } from './scripted-terminal.js';

/** The code an authenticator app shows for a typed-in key. */
export const codeForKey = (manualEntryKey: string, stepOffset = 0): string =>
  totpCode(decodeBase32(manualEntryKey), totpStepAt(new Date()) + stepOffset);
