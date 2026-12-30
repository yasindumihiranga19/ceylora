import type { Prisma } from '../generated/prisma/client.js';
import type { Terminal } from './terminal.js';

/** A reason to stop that is safe to show as it is. */
export class CommandError extends Error {}

export interface DatabaseTarget {
  host: string;
  name: string;
}

/** Where a connection URL points, without its credentials. */
export function databaseTarget(connectionUrl: string): DatabaseTarget {
  const url = new URL(connectionUrl);
  return {
    // The driver lets a ?host= parameter override the URL's own host.
    host: url.searchParams.get('host') ?? url.host,
    name: decodeURIComponent(url.pathname.slice(1)),
  };
}

/** Runs before any connection is opened. */
export async function confirmDatabase(
  terminal: Terminal,
  title: string,
  { host, name }: DatabaseTarget,
): Promise<void> {
  terminal.write(`${title}\n`);
  terminal.write(`Database: ${name}\nHost:     ${host}\n`);
  const typed = await terminal.ask('Type the database name to continue: ');
  if (typed.trim() !== name) {
    throw new CommandError('The name does not match.');
  }
}

/** Checks the live connection is the database the operator confirmed. */
export async function assertDatabase(
  client: Pick<Prisma.TransactionClient, '$queryRaw'>,
  expected: string,
): Promise<void> {
  const [{ name }] = await client.$queryRaw<
    { name: string }[]
  >`SELECT current_database()::text AS name`;
  if (name !== expected) {
    throw new CommandError(
      `Connected to "${name}" instead of the confirmed database.`,
    );
  }
}
