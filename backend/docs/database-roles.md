# Database roles

Two PostgreSQL roles, so that a compromised application cannot rewrite its own
audit log.

|                                                                      | Owner (`ceylora_owner`)          | Runtime (`ceylora_app`)                |
| -------------------------------------------------------------------- | -------------------------------- | -------------------------------------- |
| Used by                                                              | Migrations and operator commands | The running application                |
| Owns tables, triggers, functions                                     | Yes                              | No                                     |
| `audit_logs`                                                         | Everything                       | `SELECT`, `INSERT`                     |
| `user_roles`, `admin_sessions`                                       | Everything                       | `SELECT`, `INSERT`                     |
| `roles`                                                              | Everything                       | `SELECT`                               |
| `admin_invitation_enrollments`                                       | Everything                       | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |
| Other tables the application uses                                    | Everything                       | `SELECT`, `INSERT`, `UPDATE`           |
| `admin_recovery_keys`, `password_reset_tokens`, `_prisma_migrations` | Everything                       | Nothing                                |
| Create tables, change permissions                                    | Yes                              | No                                     |

The exact permissions are in
[02-grant-runtime.sql](../database/02-grant-runtime.sql). With
`NODE_ENV=production`, the application refuses to start as a role that could change
audit records or the function that protects them, or while a protecting trigger is
missing or disabled.

A compromised application can still **add** false audit records and read existing
ones. An owner or a PostgreSQL administrator can still remove them. To detect that,
copy the records regularly to a system those people cannot change.

## Setting it up

None of this is a Prisma migration: roles belong to the whole server, need an
administrator, and have different names per environment.

If roles with these names already exist, follow "A server that already has these
roles" first.

1. As an administrator, create the roles. For a database that already has tables, name
   its current owner as `owner_role`:

   ```sh
   psql -h <host> -U postgres -d postgres -v database=<database> -v owner_role=ceylora_owner -v app_role=ceylora_app -f database/01-create-roles.sql
   ```

2. Set each password with `\password ceylora_owner` and `\password ceylora_app` in
   `psql`. Store them in the secret manager, never in a script.
3. As the owner, run `npx prisma migrate deploy`.
4. As the owner, give the runtime role its permissions:

   ```sh
   psql -h <host> -U ceylora_owner -d <database> -v app_role=ceylora_app -f database/02-grant-runtime.sql
   ```

5. As the runtime role, check the result:

   ```sh
   psql -h <host> -U ceylora_app -d <database> -f database/03-verify-runtime.sql
   ```

6. Start the application with the **runtime** role in `DATABASE_URL`. The owner's
   connection must not exist on the application's servers.

## A server that already has these roles

Roles belong to the whole server, so changing one can affect other databases. Script 01
therefore stops if either name exists.

1. Review them. This changes nothing and opens no other database:

   ```sh
   psql -h <host> -U postgres -d postgres -v owner_role=ceylora_owner -v app_role=ceylora_app -f database/00-review-roles.sql
   ```

2. The runtime role must have no attribute except login, no membership, and own
   nothing. If another project uses it, choose other names instead.
3. If it has permissions on `pg_default_acl`, every new table is opened to it
   automatically, **also the audit log**, from the moment a migration creates it.
   Before migrating, stop the application and run this as the owner, connected to the
   application's database:

   ```sql
   ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM ceylora_app;
   ```

   Script 02 removes every other automatic permission, but only after the migration.

4. Back up the database, then run script 01 with `-v allow_existing=yes` added. It keeps
   both roles and their passwords, removes special attributes from the runtime role, and
   closes the database to everyone else. Continue with step 2 above.

## Every release

Migrate as the owner, run step 4 again, then start the new version. A new table has
no permissions until it is added to `02-grant-runtime.sql`, so a forgotten one
causes "permission denied", never too much access.

## Which connection a command needs

| Command                                                                                          | Connection       |
| ------------------------------------------------------------------------------------------------ | ---------------- |
| `prisma migrate deploy`, `admin:bootstrap`, `admin:recovery-key`, `admin:recover`, `audit:purge` | Owner            |
| `mfa:rotate-keys`                                                                                | Owner or runtime |

Set `DATABASE_URL` for that one terminal session, then close it. A variable that is
already set wins over `.env`.

## Undoing it

If the application gets "permission denied" after a release, run step 4 again. If a
permission is really missing, add it to the script and run it: this takes effect at
once. Do not start the application as the owner; production refuses that.

## Testing it

[database-roles.e2e-spec.ts](../test/database-roles.e2e-spec.ts) runs the
application as a restricted role on `ceylora_test`. An administrator creates that
role once with
[create-test-runtime-role.sql](../test/support/create-test-runtime-role.sql).
It worked only if the last line says `ceylora_test_runtime is ready`. Until then the
suite is **skipped**, with a warning.

The suite switches to that role instead of logging in as it, so it cannot show what a
real login may do. Script 03, run as the real runtime role, covers that before release.
