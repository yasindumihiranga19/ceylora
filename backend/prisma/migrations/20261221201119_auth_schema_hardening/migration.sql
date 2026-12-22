-- Auth schema hardening (R1–R6 + one role per user).
-- Generated with `prisma migrate diff`, then hand-edited:
--   * roles.name is converted in place (USING cast) instead of DROP/ADD COLUMN, so role rows are preserved.
--   * TIMESTAMP -> TIMESTAMPTZ conversions interpret existing values as UTC (Prisma always writes UTC).
--   * CHECK constraints added as raw SQL (not expressible in schema.prisma).
-- Any existing row that violates a new constraint makes the migration fail without changes.
-- Wrapped in an explicit transaction: all statements succeed together or none are applied.

BEGIN;

-- R3: Restrict role names
CREATE TYPE "RoleName" AS ENUM ('SUPER_ADMIN', 'CUSTOMER');

-- Fails if any existing roles.name is not exactly 'SUPER_ADMIN' or 'CUSTOMER'.
-- The existing unique index "roles_name_key" is kept and rebuilt on the new type.
ALTER TABLE "roles"
  ALTER COLUMN "name" SET DATA TYPE "RoleName" USING "name"::"RoleName";

-- One role per user (composite PK and foreign keys unchanged)
CREATE UNIQUE INDEX "user_roles_user_id_key" ON "user_roles"("user_id");

-- R1: One account per provider per user
-- New unique index leads with user_id, so it also serves the FK; the old plain index is redundant.
CREATE UNIQUE INDEX "auth_accounts_user_id_provider_key" ON "auth_accounts"("user_id", "provider");
DROP INDEX "auth_accounts_user_id_idx";

-- R2: Email must be stored trimmed and lowercase
ALTER TABLE "users"
  ADD CONSTRAINT "users_email_normalized_chk" CHECK ("email" = lower(btrim("email")));

-- R4: EMAIL accounts require a password hash; GOOGLE accounts must not have one
ALTER TABLE "auth_accounts"
  ADD CONSTRAINT "auth_accounts_password_hash_by_provider_chk" CHECK (
    ("provider" = 'EMAIL'  AND "password_hash" IS NOT NULL) OR
    ("provider" = 'GOOGLE' AND "password_hash" IS NULL)
  );

-- R6: last_name optional (single-name users, Google accounts without family_name)
ALTER TABLE "users" ALTER COLUMN "last_name" DROP NOT NULL;

-- R5: Timezone-aware timestamps (existing values interpreted as UTC)
ALTER TABLE "users"
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "updated_at" SET DATA TYPE TIMESTAMPTZ(3) USING "updated_at" AT TIME ZONE 'UTC';

ALTER TABLE "roles"
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC';

ALTER TABLE "user_roles"
  ALTER COLUMN "assigned_at" SET DATA TYPE TIMESTAMPTZ(3) USING "assigned_at" AT TIME ZONE 'UTC';

ALTER TABLE "auth_accounts"
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "updated_at" SET DATA TYPE TIMESTAMPTZ(3) USING "updated_at" AT TIME ZONE 'UTC';

ALTER TABLE "email_verification_tokens"
  ALTER COLUMN "expires_at" SET DATA TYPE TIMESTAMPTZ(3) USING "expires_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "used_at"    SET DATA TYPE TIMESTAMPTZ(3) USING "used_at"    AT TIME ZONE 'UTC',
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC';

ALTER TABLE "password_reset_tokens"
  ALTER COLUMN "expires_at" SET DATA TYPE TIMESTAMPTZ(3) USING "expires_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "used_at"    SET DATA TYPE TIMESTAMPTZ(3) USING "used_at"    AT TIME ZONE 'UTC',
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC';

ALTER TABLE "sessions"
  ALTER COLUMN "expires_at" SET DATA TYPE TIMESTAMPTZ(3) USING "expires_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "revoked_at" SET DATA TYPE TIMESTAMPTZ(3) USING "revoked_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "created_at" SET DATA TYPE TIMESTAMPTZ(3) USING "created_at" AT TIME ZONE 'UTC',
  ALTER COLUMN "updated_at" SET DATA TYPE TIMESTAMPTZ(3) USING "updated_at" AT TIME ZONE 'UTC';

COMMIT;
