import type { Prisma } from '../generated/prisma/client.js';

/** An invitation that can still be accepted. */
export const usable = (now: Date) =>
  ({
    status: 'PENDING',
    expiresAt: { gt: now },
  }) as const satisfies Prisma.AdminInvitationWhereInput;

/**
 * Marks matching overdue invitations EXPIRED and discards what their invitees
 * had submitted. Nothing depends on this having run: every check also compares
 * expiresAt. It frees the email for a new invitation.
 */
export async function expireOverdue(
  tx: Prisma.TransactionClient,
  match: { id: string } | { email: string },
  now: Date,
): Promise<void> {
  await tx.adminInvitation.updateMany({
    where: { ...match, status: 'PENDING', expiresAt: { lte: now } },
    data: { status: 'EXPIRED' },
  });
  await tx.adminInvitationEnrollment.deleteMany({
    where: { invitation: { ...match, status: 'EXPIRED' } },
  });
}
