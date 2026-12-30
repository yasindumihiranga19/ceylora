-- Shows what two existing roles are and own. Changes nothing.
-- Run before 01-create-roles.sql on a server that already has roles with these
-- names, as an administrator or any other role, connected to any database:
--   psql -v owner_role=ceylora_owner -v app_role=ceylora_app -f 00-review-roles.sql
-- It reads PostgreSQL's server-wide lists only, never the data of a database.
\set ON_ERROR_STOP on
BEGIN READ ONLY;

\echo 'Attributes. The runtime role must have none except login:'
SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolconfig
FROM pg_roles WHERE rolname IN (:'owner_role', :'app_role') ORDER BY rolname;

\echo 'Memberships. The runtime role must not be a member of anything:'
SELECT r.rolname AS role, m.rolname AS member, a.admin_option, a.set_option
FROM pg_auth_members a
JOIN pg_roles r ON r.oid = a.roleid
JOIN pg_roles m ON m.oid = a.member
WHERE r.rolname IN (:'owner_role', :'app_role') OR m.rolname IN (:'owner_role', :'app_role');

\echo 'What they own or may use, per database. The runtime role must own nothing.'
\echo 'pg_default_acl means automatic permissions on every new table:'
SELECT r.rolname, coalesce(d.datname, '(server)') AS database,
  CASE s.deptype WHEN 'o' THEN 'owns' WHEN 'a' THEN 'has permissions on' ELSE s.deptype::text END AS relation,
  s.classid::regclass AS kind, count(*)
FROM pg_shdepend s
JOIN pg_roles r ON r.oid = s.refobjid AND s.refclassid = 'pg_authid'::regclass
LEFT JOIN pg_database d ON d.oid = s.dbid
WHERE r.rolname IN (:'owner_role', :'app_role')
GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4;

COMMIT;
