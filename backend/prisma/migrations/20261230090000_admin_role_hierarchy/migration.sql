-- Admin role hierarchy: SUPER_ADMIN becomes SENIOR_SUPER_ADMIN, JUNIOR_SUPER_ADMIN is added.
-- Based on Prisma's enum-replacement pattern, then hand-edited:
--   * Existing SUPER_ADMIN rows are mapped to SENIOR_SUPER_ADMIN during the type conversion
--     (a plain cast would fail on them).
--   * Missing role rows are inserted, so all three roles exist afterwards, also on a fresh database.
--     No users or role assignments are created.
-- The enum is replaced rather than extended because PostgreSQL does not allow a value added with
-- ALTER TYPE ... ADD VALUE to be used in the same transaction.
-- roles.id values are unchanged and user_roles is not touched, so every assignment is preserved.
-- Wrapped in an explicit transaction: all statements succeed together or none are applied.

BEGIN;

CREATE TYPE "RoleName_new" AS ENUM ('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN', 'CUSTOMER');

-- The existing unique index "roles_name_key" is kept and rebuilt on the new type.
ALTER TABLE "roles"
  ALTER COLUMN "name" SET DATA TYPE "RoleName_new" USING (
    CASE "name"::text
      WHEN 'SUPER_ADMIN' THEN 'SENIOR_SUPER_ADMIN'
      ELSE "name"::text
    END
  )::"RoleName_new";

DROP TYPE "RoleName";
ALTER TYPE "RoleName_new" RENAME TO "RoleName";

-- Runs after the conversion, so a former SUPER_ADMIN row already counts as SENIOR_SUPER_ADMIN.
-- Existing rows keep their id, description and created_at.
-- roles.id has no database default (Prisma Client generates it), so it is set here.
INSERT INTO "roles" ("id", "name")
VALUES
  (gen_random_uuid(), 'SENIOR_SUPER_ADMIN'),
  (gen_random_uuid(), 'JUNIOR_SUPER_ADMIN'),
  (gen_random_uuid(), 'CUSTOMER')
ON CONFLICT ("name") DO NOTHING;

COMMIT;
