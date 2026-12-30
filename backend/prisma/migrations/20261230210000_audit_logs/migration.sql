-- Audit log.
-- Only adds one enum, one new, empty table and its triggers: no existing table or row is changed.
-- Generated with `prisma migrate diff`; the CHECK constraint and triggers are raw SQL.
-- Wrapped in an explicit transaction: all statements succeed together or none are applied.

BEGIN;

-- CreateEnum
CREATE TYPE "AuditResult" AS ENUM ('SUCCESS', 'DENIED');

-- CreateTable
CREATE TABLE "audit_logs" (
    "id" UUID NOT NULL,
    "actor_user_id" UUID,
    "action" VARCHAR(64) NOT NULL,
    "target_type" VARCHAR(32) NOT NULL,
    "target_id" VARCHAR(100),
    "result" "AuditResult" NOT NULL,
    "ip_address" VARCHAR(45),
    "user_agent" VARCHAR(255),
    "metadata" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "audit_logs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "audit_logs_created_at_id_idx" ON "audit_logs"("created_at", "id");

-- CreateIndex
CREATE INDEX "audit_logs_actor_user_id_created_at_idx" ON "audit_logs"("actor_user_id", "created_at");

-- CreateIndex
CREATE INDEX "audit_logs_action_created_at_idx" ON "audit_logs"("action", "created_at");

-- CreateIndex
CREATE INDEX "audit_logs_target_type_target_id_created_at_idx" ON "audit_logs"("target_type", "target_id", "created_at");

-- Bounded and always an object. The application also validates each action's fields.
ALTER TABLE "audit_logs"
  ADD CONSTRAINT "audit_logs_metadata_chk" CHECK (
    jsonb_typeof("metadata") = 'object' AND octet_length("metadata"::text) <= 4096
  );

-- Append-only. The one exception is the retention command: it must opt in, per
-- transaction, and even then can only delete records older than six months.
-- This stops the application and mistakes, not someone who owns the table: a
-- table owner can drop triggers (see docs/audit-logging.md).
CREATE FUNCTION "audit_logs_append_only"() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF current_setting('ceylora.audit_retention', true) = 'on'
      AND OLD."created_at" < now() - INTERVAL '6 months' THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'audit_logs is append-only: % is not allowed', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER "audit_logs_append_only_row"
  BEFORE UPDATE OR DELETE ON "audit_logs"
  FOR EACH ROW EXECUTE FUNCTION "audit_logs_append_only"();

CREATE TRIGGER "audit_logs_append_only_truncate"
  BEFORE TRUNCATE ON "audit_logs"
  FOR EACH STATEMENT EXECUTE FUNCTION "audit_logs_append_only"();

COMMIT;
