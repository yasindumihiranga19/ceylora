-- Admin invitations.
-- Only adds one enum and two new, empty tables: no existing table or row is changed.
-- Generated with `prisma migrate diff`; the partial unique index and CHECK constraints are raw SQL.
-- Wrapped in an explicit transaction: all statements succeed together or none are applied.

BEGIN;

-- CreateEnum
CREATE TYPE "AdminInvitationStatus" AS ENUM ('PENDING', 'ACCEPTED', 'EXPIRED', 'REVOKED');

-- Invitations to become a junior admin. Token hashes only.
CREATE TABLE "admin_invitations" (
    "id" UUID NOT NULL,
    "email" VARCHAR(255) NOT NULL,
    "token_hash" VARCHAR(255) NOT NULL,
    "invited_by_id" UUID NOT NULL,
    "status" "AdminInvitationStatus" NOT NULL DEFAULT 'PENDING',
    "expires_at" TIMESTAMPTZ(3) NOT NULL,
    "email_sent_at" TIMESTAMPTZ(3),
    "accepted_at" TIMESTAMPTZ(3),
    "revoked_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "admin_invitations_pkey" PRIMARY KEY ("id")
);

-- An invitee's submitted details until MFA is confirmed. Holds an Argon2id hash and
-- AES-256-GCM output, never a plain password or secret.
CREATE TABLE "admin_invitation_enrollments" (
    "invitation_id" UUID NOT NULL,
    "account_id" UUID NOT NULL,
    "first_name" VARCHAR(100) NOT NULL,
    "last_name" VARCHAR(100),
    "password_hash" VARCHAR(255) NOT NULL,
    "secret_encrypted" VARCHAR(255) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "admin_invitation_enrollments_pkey" PRIMARY KEY ("invitation_id")
);

-- CreateIndex
CREATE UNIQUE INDEX "admin_invitations_token_hash_key" ON "admin_invitations"("token_hash");

-- CreateIndex
CREATE INDEX "admin_invitations_invited_by_id_idx" ON "admin_invitations"("invited_by_id");

-- CreateIndex
CREATE INDEX "admin_invitations_created_at_idx" ON "admin_invitations"("created_at");

-- One pending invitation per email (partial index, not expressible in schema.prisma)
CREATE UNIQUE INDEX "admin_invitations_pending_email_key" ON "admin_invitations"("email") WHERE "status" = 'PENDING';

-- Same rule as users_email_normalized_chk
ALTER TABLE "admin_invitations"
  ADD CONSTRAINT "admin_invitations_email_normalized_chk" CHECK ("email" = lower(btrim("email")));

-- accepted_at is set if and only if accepted; revoked_at if and only if revoked
ALTER TABLE "admin_invitations"
  ADD CONSTRAINT "admin_invitations_status_timestamps_chk" CHECK (
    ("accepted_at" IS NOT NULL) = ("status" = 'ACCEPTED') AND
    ("revoked_at" IS NOT NULL) = ("status" = 'REVOKED')
  );

-- AddForeignKey
ALTER TABLE "admin_invitations" ADD CONSTRAINT "admin_invitations_invited_by_id_fkey" FOREIGN KEY ("invited_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "admin_invitation_enrollments" ADD CONSTRAINT "admin_invitation_enrollments_invitation_id_fkey" FOREIGN KEY ("invitation_id") REFERENCES "admin_invitations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

COMMIT;
