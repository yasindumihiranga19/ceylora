import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * The statements of a script in database/, for running inside a transaction:
 * without psql's own commands, comments and transaction control.
 */
export function readStatements(file: string, appRole: string): string[] {
  const script = readFileSync(
    resolve(import.meta.dirname, '../../database', file),
    'utf8',
  )
    .replace(/^\\.*$/gm, '')
    .replace(/--.*$/gm, '')
    .replaceAll(':"app_role"', `"${appRole}"`)
    .replaceAll(":'app_role'", `'${appRole}'`);
  // A semicolon inside $$ ... $$ does not end the statement.
  const statements = script.match(/(?:\$\$[\s\S]*?\$\$|[^;])+/g) ?? [];
  return statements
    .map((statement) => statement.trim())
    .filter((text) => text && !/^(BEGIN|COMMIT)/.test(text));
}
