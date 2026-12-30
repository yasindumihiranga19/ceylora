/**
 * Runs before every e2e test file. Loads .env.test over the environment and
 * refuses to continue unless DATABASE_URL points at a dedicated test database,
 * so e2e tests can never write to the development database (ceylora_db).
 */
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseEnv } from 'node:util';

const envFile = resolve(import.meta.dirname, '..', '.env.test');

if (!existsSync(envFile)) {
  throw new Error(
    `E2E tests need ${envFile} pointing at the test database (see the setup instructions).`,
  );
}

// .env.test wins over anything already set, including values from .env.
for (const [key, value] of Object.entries(
  parseEnv(readFileSync(envFile, 'utf8')),
)) {
  process.env[key] = value;
}

// A throwaway key unless .env.test sets one: test secrets need not outlive the run.
process.env.MFA_ENCRYPTION_KEY ??= randomBytes(32).toString('base64');

const databaseUrl = process.env.DATABASE_URL ?? '';
const databaseName = URL.canParse(databaseUrl)
  ? decodeURIComponent(new URL(databaseUrl).pathname.slice(1))
  : '';

if (!databaseName.endsWith('_test') || databaseName === 'ceylora_db') {
  throw new Error(
    `Refusing to run e2e tests: DATABASE_URL must name a database ending in "_test" (got "${databaseName || 'none'}").`,
  );
}
