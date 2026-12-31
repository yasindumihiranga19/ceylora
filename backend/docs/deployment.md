# Production deployment

Passing tests do not make the project ready for production. Every item here needs
someone to confirm it on the real environment.

## Blockers

- [ ] **Email provider.** None exists yet, and with `NODE_ENV=production` the
      application refuses to start. Implement `Mailer` and bind it in `MailModule`.
      `delivers` must be `true`, each method must reject when the provider does not
      accept the email, and neither links nor tokens may be logged.
      Customers also need it to reset a forgotten password, and admins to sign in on a
      new browser while someone is guessing their password. The verification email
      must say that its link leads to choosing a password, and that it can be
      ignored by anyone who did not register.
- [ ] **Shared rate-limit storage**, if more than one instance runs. Limits,
      also those on password guessing per account, are counted in each process's memory:
      each instance would allow the full number, and a restart clears them.

## Environment

- [ ] `NODE_ENV=production`. It has no default.
- [ ] `JWT_ACCESS_SECRET` and `MFA_ENCRYPTION_KEY` are newly generated for
      production, as `.env.example` shows, and come from a secret manager.
- [ ] `EMAIL_VERIFICATION_URL`, `ADMIN_INVITATION_URL`, `ADMIN_SIGN_IN_LINK_URL`,
      `PASSWORD_RESET_URL` and `CORS_ORIGINS` use HTTPS.
- [ ] `TRUST_PROXY` lists the reverse proxies (below).
- [ ] The server's clock is synchronized. Authenticator codes allow about 30 seconds
      of difference.

### MFA encryption key

If `MFA_ENCRYPTION_KEY` is lost, no admin can sign in with an authenticator.
[MFA encryption keys](mfa-key-rotation.md) describes backup, rotation and rollback.

- [ ] Backed up in a second secure place, **not** next to the database backups:
      whoever has both can produce every admin's codes.
- [ ] Restoring it has been tested together with a database backup.
- [ ] Changed only by rotation, never replaced in place.

## Reverse proxy

The application serves plain HTTP and must sit behind a proxy that terminates TLS.

- [ ] The application's port is reachable from the proxy only.
- [ ] `TRUST_PROXY` holds the address or CIDR range of each proxy, never a range that
      includes clients. Left empty behind a proxy, all visitors share one rate limit
      and audit records show the proxy's address.
- [ ] The proxy sets `X-Forwarded-For` itself. Replacing the client's value is
      safest; appending to it also works, because only the part added by trusted
      proxies is believed.
- [ ] HTTP redirects to HTTPS.
- [ ] The proxy limits connections, body size (the API accepts 100 KB) and time.
- [ ] The web app and the API share a registrable domain (such as `ceylora.example`
      and `api.ceylora.example`). The refresh cookie is `SameSite=Strict`.

For nginx:

```nginx
location /api/ {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 100k;
}
```

## Database

- [ ] The connection uses TLS with verification (`sslmode=verify-full` in
      `DATABASE_URL`) unless the database is on the same host. This is not enforced.
- [ ] PostgreSQL is not reachable from the internet.
- [ ] Backups are encrypted, and a restore has been tested.

### Roles

The application must not own its tables. [Database roles](database-roles.md) explains
the setup, the minimum permissions and what each command needs.

- [ ] The owner and runtime roles exist, with different passwords.
- [ ] `database/02-grant-runtime.sql` ran after the last migration.
- [ ] `database/03-verify-runtime.sql` passes as the runtime role.
- [ ] `DATABASE_URL` on the servers is the runtime role's, and the owner's is not
      stored there. Production refuses to start otherwise.

## Release

- [ ] Build in CI from a clean checkout: `npm ci`, `npx prisma generate`,
      `npm run build`, all tests, `npm audit`.
- [ ] Install on the server with `npm ci --omit=dev --omit=optional`. Leaving out
      `--omit=optional` also installs the Prisma command line and its dependencies,
      which the running application does not use.
- [ ] Back up the database.
- [ ] Review `npx prisma migrate status`, then run `npx prisma migrate deploy` from
      CI, with the owner's connection, **before** starting the new version: it needs
      every migration, including `20261230220000_admin_recovery_keys`. Never use
      `migrate dev`, `migrate reset` or `db push` on this database.
- [ ] Run `database/02-grant-runtime.sql` as the owner after the migrations.
- [ ] `20261230090000_admin_role_hierarchy` rewrites `roles` under an exclusive lock.
      Apply it in a quiet moment.
- [ ] Run `node dist/admin-bootstrap/main.js` once, and store the recovery codes
      offline.
- [ ] Run `node dist/admin-recovery/key-main.js`, store the offline recovery key and
      prepare the owner file. Without that key,
      [emergency recovery](senior-admin-recovery.md) is impossible.
- [ ] Invite further admins. Only one Senior Admin can be created.

## After release

- [ ] Signing in, refreshing and signing out work through the proxy, and a new audit
      record shows a real client address.
- [ ] A sixth login attempt within a minute gets 429, also with a forged
      `X-Forwarded-For`.
- [ ] Alerts exist for `Refresh token reuse detected`, `MFA attempt limit reached`,
      `Password attempt limit reached`,
      `Audit record lost`, every audit record whose action starts with
      `SENIOR_ADMIN_`, and any increase in 5xx answers.
- [ ] `npm run audit:purge` follows [the retention policy](audit-logging.md#retention).
      Expired sessions, challenges, invitations and reset tokens are not cleaned up yet.

## Rollback and disaster recovery

- **Bad release**: start the previous version again. Migrations are not undone, so
  check first that the old version works with the new tables. Before going back to a
  version without MFA key versions, follow
  [going back](mfa-key-rotation.md#going-back).
- **Database lost**: create the roles, restore the backup as the owner, run
  `02-grant-runtime.sql` and `03-verify-runtime.sql`, configure every MFA key in use
  when the backup was made, then start the application. Permissions may be missing from
  a backup. Sessions ended after the backup are live again: end them all before opening
  the site.
- **Backup and MFA key both stolen**: treat every authenticator as known to the
  attacker.
- **Senior Admin locked out**: [emergency recovery](senior-admin-recovery.md).
- [ ] A full restore has been practised, and its duration written down.
