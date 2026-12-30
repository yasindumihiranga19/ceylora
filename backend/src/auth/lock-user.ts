import type { Prisma } from '../generated/prisma/client.js';

/**
 * Locks a user's row until the transaction ends. Starting a customer's
 * session, revoking all of them, and changing their password or status take
 * this lock first and then read the state they depend on. Refresh and logout
 * need no lock: they only change one existing session, atomically.
 */
export async function lockUser(
  tx: Pick<Prisma.TransactionClient, '$queryRaw'>,
  userId: string,
): Promise<void> {
  await tx.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR UPDATE`;
}
