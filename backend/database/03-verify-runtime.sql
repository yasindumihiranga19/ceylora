-- Checks the separation. Changes nothing, and fails with the reason.
-- Run as the runtime role, connected to the application's database:
--   psql -f 03-verify-runtime.sql
\set ON_ERROR_STOP on
BEGIN READ ONLY;

DO $$
DECLARE
  problem text;
BEGIN
  SELECT string_agg(reason, '; ') INTO problem FROM (
    SELECT 'the role is too powerful' AS reason FROM pg_roles
      WHERE rolname = current_user
        AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)
    UNION ALL
    SELECT 'the role is a member of ' || rolname FROM pg_roles
      WHERE rolname <> current_user AND pg_has_role(oid, 'MEMBER')
    UNION ALL
    SELECT 'the role owns or can act as the owner of ' || relname FROM pg_class
      WHERE relnamespace = 'public'::regnamespace AND pg_has_role(relowner, 'MEMBER')
    UNION ALL
    SELECT 'the role owns or can act as the owner of function ' || proname FROM pg_proc
      WHERE pronamespace = 'public'::regnamespace AND pg_has_role(proowner, 'MEMBER')
    UNION ALL
    SELECT 'the role can create objects' WHERE has_schema_privilege('public', 'CREATE')
    UNION ALL
    SELECT 'the role can skip triggers'
      WHERE has_parameter_privilege('session_replication_role', 'SET')
    UNION ALL
    SELECT 'the role can ' || action || ' audit records'
      FROM unnest(ARRAY['UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER']) AS action
      WHERE has_table_privilege('audit_logs', action)
    UNION ALL
    SELECT 'the role can UPDATE a column of audit records'
      WHERE has_any_column_privilege('audit_logs', 'UPDATE')
        AND NOT has_table_privilege('audit_logs', 'UPDATE')
    UNION ALL
    SELECT 'the role automatically gets permissions on new tables' WHERE EXISTS (
      SELECT FROM pg_default_acl, aclexplode(defaclacl) AS granted
      WHERE defaclobjtype = 'r'
        AND CASE granted.grantee WHEN 0 THEN true ELSE pg_has_role(granted.grantee, 'MEMBER') END
    )
    UNION ALL
    SELECT 'the role cannot ' || action || ' audit records'
      FROM unnest(ARRAY['SELECT', 'INSERT']) AS action
      WHERE NOT has_table_privilege('audit_logs', action)
    UNION ALL
    -- Without these, no reset email is sent although the request succeeds.
    SELECT 'the role cannot ' || action || ' password reset tokens'
      FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE']) AS action
      WHERE NOT has_table_privilege('password_reset_tokens', action)
    UNION ALL
    SELECT 'the role can change ' || name
      FROM unnest(ARRAY['roles', 'user_roles', '_prisma_migrations']) AS name
      WHERE has_table_privilege(name, 'UPDATE') OR has_table_privilege(name, 'DELETE')
    UNION ALL
    SELECT 'the role can access recovery keys'
      FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) AS action
      WHERE has_table_privilege(to_regclass('admin_recovery_keys'), action)
    UNION ALL
    SELECT 'an audit trigger is missing, disabled or replaced' WHERE (
      SELECT count(*) FROM pg_trigger JOIN pg_proc ON pg_proc.oid = tgfoid
      WHERE tgrelid = 'audit_logs'::regclass AND tgenabled IN ('O', 'A')
        AND tgname IN ('audit_logs_append_only_row', 'audit_logs_append_only_truncate')
        AND proname = 'audit_logs_append_only'
    ) < 2
  ) AS checks;
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'Not separated: %', problem;
  END IF;
  RAISE NOTICE 'The runtime role is correctly restricted.';
END
$$;

COMMIT;
