# MFA encryption keys

Admin authenticator secrets are encrypted with AES-256-GCM. Each stored value starts
with the version of its key, such as `v1.`, and is bound to its user. The keys exist
only in the environment, never in the database.

| Variable                        | Meaning                                    |
| ------------------------------- | ------------------------------------------ |
| `MFA_ENCRYPTION_KEY`            | Version 1, the original key                |
| `MFA_ENCRYPTION_KEYS`           | Later versions: `2:<key>`, comma-separated |
| `MFA_ENCRYPTION_ACTIVE_VERSION` | Encrypts new secrets. Default: 1           |

Every configured key decrypts the values that name it. Existing installations need no
change: without the last two variables everything works as before.

The application refuses to start if the active key is missing, a key or version is
repeated, a stored secret needs a version that is not configured, or a key is
**wrong**, meaning that it decrypts none of its records. If only some records of a
version are damaged it does start: those logins fail with a 500, and
`npm run mfa:rotate-keys` lists the records. No error shows a key or a secret.

No part of CEYLORA ever creates, changes or deletes a key. A person does that.

## Generating and storing a key

- Generate it on a trusted computer, with this command only. Never invent one, derive
  it from a password, or reuse one from another environment or purpose:

  ```sh
  node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
  ```

- It is shown on the screen: nobody watching, no screen sharing. Copy it straight to
  the secret manager, then close the terminal and clear the clipboard.
- Never put it in the project, a ticket, a chat or an email. On a server, only the
  application's own account may read it.
- Use a different key for development, testing and production.

## Backup

- Keep every key in the secret manager and in a second, offline place, labelled with
  its version and dates.
- **Never** next to the database backups: whoever has both can produce every admin's
  codes.
- Keep a retired key for as long as any database backup made while it was in use.
- Test a restore of keys and database together.

## Rotating

Rotate if a key may have leaked, when someone who knew it leaves, or on your schedule.
Admins keep their authenticator. Someone who signs in at the very moment their record
is re-encrypted may have to enter the code again. Each step is a deployment of its own, to **every** server,
before the next one begins.

1. **Back up** the database, and [generate](#generating-and-storing-a-key) and back up
   the new key.
2. **Add it** as `MFA_ENCRYPTION_KEYS=2:<key>`. The active version stays 1. Every
   server must be able to read version 2 before any server writes it.
3. **Activate it** with `MFA_ENCRYPTION_ACTIVE_VERSION=2`. New secrets use version 2.
4. **Re-encrypt** with `npm run mfa:rotate-keys` (on a server:
   `node dist/mfa-key-rotation/main.js`), with the same three variables. It first
   proves that every record decrypts, and changes nothing if one does not. Each
   record is changed only after the new value was decrypted and compared.
5. **Verify**: run it again. It must report only `v2` and
   "Verified: every record decrypts with v2".
6. **Wait** at least 24 hours, the lifetime of an admin invitation, then run it once
   more.
7. **Retire** the old key, as below.

After a **leak**, rotation alone is not enough: whoever has the old key and an old copy
of the database still has the secrets. Every admin then also needs a new
authenticator, for which there is only
[Senior Admin recovery](senior-admin-recovery.md) so far.

Each change is recorded as `ADMIN_MFA_KEY_ROTATED` or
`ADMIN_INVITATION_MFA_KEY_ROTATED`, with the versions and no secret.

## Retiring a key

Only after step 6, and only by hand:

1. The command reports no record of the old version.
2. Remove the key from the environment of every server, and from any `.env` file, then
   restart. If a record still needed it, the application refuses to start: put it back
   and repeat step 4.
3. Sign in once as an admin.
4. Mark it "retired" with the date in the secret manager, and keep it. Backups made
   while it was in use are useless without it.
5. Destroy it only when the last such backup is gone. Never use its number again.

## If it stops halfway

Nothing is lost. Each record is saved on its own, together with its audit record, and
the application reads both versions. Run the command again: it continues with what is
left.

## Going back

- **Before step 4**: set the active version back to 1. Keep `MFA_ENCRYPTION_KEYS` if
  step 3 was reached, because new secrets may use version 2.
- **After step 4**: set the active version to 1, keep both keys, and run the command.
  It re-encrypts everything to version 1.
- **To an older application version** without key versions: first go back to version 1
  as above, until the command reports only `v1`. That version cannot read `v2`.

## Restoring a backup

A restored database needs the keys that were in use when it was made. Configure them
all, start the application, then run the command to move everything to the active key.

## If a key is lost

The secrets it encrypted cannot be recovered, and those authenticators stop working.
Unused recovery codes still work, because they do not depend on the key. Restore the
key from its backup. If there is none:

1. Remove nothing, and set no other key under the lost version's number.
2. The application does not start while records need a missing key. This is
   deliberate; there is no switch to skip it.
3. The Senior Admin's authenticator is replaced with
   [the recovery command](senior-admin-recovery.md), which needs only the active key.
   Junior Admins' records have no such command yet, so plan that change with a
   developer and a database backup.
