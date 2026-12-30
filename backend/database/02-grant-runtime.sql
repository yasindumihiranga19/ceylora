-- Gives the runtime role exactly what the application uses, and nothing else.
-- Run as the owner role, connected to the application's database, after every
-- migration and before starting the new version:
--   psql -v app_role=ceylora_app -f 02-grant-runtime.sql
-- Safe to repeat: it removes everything first, in one transaction, so running
-- servers never see a state in between. A new table gets no access until it is
-- added here.
\set ON_ERROR_STOP on
BEGIN;

SELECT set_config('ceylora.app_role', :'app_role', true);

DO $$
BEGIN
  IF EXISTS (
    SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace
      AND pg_has_role(current_setting('ceylora.app_role'), relowner, 'MEMBER')
  ) THEN
    RAISE EXCEPTION '% owns tables here, so it cannot be the runtime role', current_setting('ceylora.app_role');
  END IF;
END
$$;

-- Automatic permissions would open every new table, also the audit log, from the
-- moment a migration creates it.
ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM :"app_role";
ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM :"app_role";
ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM :"app_role";
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM :"app_role";
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM :"app_role";
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM :"app_role";

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM :"app_role";
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, :"app_role";
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, :"app_role";
REVOKE ALL ON SCHEMA public FROM :"app_role";
GRANT USAGE ON SCHEMA public TO :"app_role";

GRANT SELECT, INSERT, UPDATE ON
  users,
  auth_accounts,
  sessions,
  email_verification_tokens,
  password_reset_tokens,
  admin_mfa,
  mfa_recovery_codes,
  admin_login_challenges,
  admin_invitations,
  admin_invitation_enrollments
TO :"app_role";
GRANT DELETE ON admin_invitation_enrollments TO :"app_role";

-- Written once and never changed: the application cannot change a user's role.
GRANT SELECT, INSERT ON user_roles, admin_sessions TO :"app_role";
GRANT SELECT ON roles TO :"app_role";

-- No access to admin_recovery_keys: only the owner's commands use them, so a
-- compromised application cannot prepare a way around MFA.

-- Append-only, whatever happens to the triggers.
GRANT SELECT, INSERT ON audit_logs TO :"app_role";

COMMIT;
