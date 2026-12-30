-- Creates the restricted role that test/database-roles.e2e-spec.ts acts as.
-- Run once, as a PostgreSQL administrator, against the test database only:
--   psql -U postgres -d ceylora_test -f test/support/create-test-runtime-role.sql
-- It worked only if the last line says "ceylora_test_runtime is ready".
-- The role cannot log in and has no password: only the test database's owner
-- can switch to it. The test itself grants and revokes its table permissions.
-- To remove it: DROP ROLE ceylora_test_runtime;
\set ON_ERROR_STOP on
BEGIN;

DO $$
BEGIN
  IF current_database() <> 'ceylora_test' THEN
    RAISE EXCEPTION 'Connect to ceylora_test, not %', current_database();
  END IF;
END
$$;

CREATE ROLE ceylora_test_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

SELECT format('GRANT ceylora_test_runtime TO %I WITH ADMIN FALSE, INHERIT FALSE, SET TRUE', pg_get_userbyid(datdba))
FROM pg_database WHERE datname = 'ceylora_test'
\gexec

COMMIT;

\pset tuples_only on
SELECT rolname || ' is ready' FROM pg_roles WHERE rolname = 'ceylora_test_runtime';
