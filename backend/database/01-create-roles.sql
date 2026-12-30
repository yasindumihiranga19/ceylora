-- Creates the owner and runtime roles. See docs/database-roles.md.
-- Run once, as a PostgreSQL administrator, connected to any database:
--   psql -v database=<name> -v owner_role=ceylora_owner -v app_role=ceylora_app -f 01-create-roles.sql
-- Stops if a role already exists, because other databases may depend on it.
-- Review it with 00-review-roles.sql, then add: -v allow_existing=yes
-- No password is set here: set each one afterwards with psql's \password, which
-- does not show or log it.
\set ON_ERROR_STOP on
\if :{?allow_existing}
\else
  \set allow_existing no
\endif
BEGIN;

SELECT set_config('ceylora.owner_role', :'owner_role', true),
  set_config('ceylora.app_role', :'app_role', true),
  set_config('ceylora.allow_existing', :'allow_existing', true);

DO $$
DECLARE
  owner_role text := current_setting('ceylora.owner_role');
  app_role text := current_setting('ceylora.app_role');
  existing text;
BEGIN
  IF owner_role = app_role THEN
    RAISE EXCEPTION 'The owner and the runtime role must be different';
  END IF;
  SELECT string_agg(rolname, ', ') INTO existing
    FROM pg_roles WHERE rolname IN (owner_role, app_role);
  IF existing IS NOT NULL AND current_setting('ceylora.allow_existing') <> 'yes' THEN
    RAISE EXCEPTION 'Already on this server: %. Nothing was changed. Review them with 00-review-roles.sql', existing;
  END IF;
END
$$;

SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', name)
FROM (VALUES (:'owner_role'), (:'app_role')) AS wanted (name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name)
\gexec

-- An existing runtime role loses any attribute it should not have.
ALTER ROLE :"app_role" NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- In PostgreSQL 17 the database owner also controls the public schema.
ALTER DATABASE :"database" OWNER TO :"owner_role";
REVOKE ALL ON DATABASE :"database" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"database" TO :"app_role";

COMMIT;
