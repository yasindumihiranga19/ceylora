-- Offline recovery keys for senior admins.
-- Only adds one new, empty table: no existing table or row is changed.
-- Generated with `prisma migrate diff`.
-- Wrapped in an explicit transaction: all statements succeed together or none are applied.
-- The runtime role gets no access: only the database owner's commands use this table.

BEGIN;

-- CreateTable
CREATE TABLE "admin_recovery_keys" (
    "user_id" UUID NOT NULL,
    "key_hash" VARCHAR(255) NOT NULL,
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "admin_recovery_keys_pkey" PRIMARY KEY ("user_id")
);

-- AddForeignKey
ALTER TABLE "admin_recovery_keys" ADD CONSTRAINT "admin_recovery_keys_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

COMMIT;
