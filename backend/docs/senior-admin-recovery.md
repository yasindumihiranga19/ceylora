# Senior Admin emergency recovery

CEYLORA has one owner, who is its only Senior Admin. This is how that person replaces
a lost authenticator without anyone else's approval, and without a way around MFA.

- **Phone lost, recovery codes left:** sign in with a code for anything urgent. There
  is no screen to replace an authenticator, so then run the recovery below.
- **Phone and codes both lost:** run the recovery below.

It is a command, not an API route. The old authenticator stays in force until the new
one is proven, so there is never a moment without MFA.

## What authorizes a recovery

The command checks all three. No typed word or signed paper replaces any of them.

| Proof                                | Shows                                              |
| ------------------------------------ | -------------------------------------------------- |
| The database owner's connection      | Control of the server, not just of the application |
| The Senior Admin's password          | Something only the owner knows                     |
| The current **offline recovery key** | Something the owner prepared and kept              |

The key can only be created with the password **and** the working authenticator. Only
its SHA-256 hash is stored, in a table that the running application cannot access. It
works once, and each recovery issues the next one.

The identity check below is a **written procedure that software cannot verify**. It
protects against being tricked. The three proofs protect against someone who lies.

## Prepare now, while you can sign in

Without this there is no recovery.

1. Run `npm run admin:recovery-key` (on a server:
   `node dist/admin-recovery/key-main.js`) with the owner's connection. It asks for
   your password and a code, and shows the key once.
2. Write it on paper, two copies, in two places only you control, such as a home safe
   and a bank deposit box. Not in email, a photo, the cloud or this project, and never
   with your password, phone, recovery codes or database credentials.
3. Put an **owner file** with one copy: a copy of your national ID, the business
   registration naming you as owner, your phone number on file, and a signed, dated
   statement of who may operate this command for you, or that only you may.
4. Note the date in a calendar: check both copies every six months, and practise on a
   test database once a year.

Create a new key whenever a copy may have been seen or lost. The earlier one stops
working at once.

## Recover

1. **Pause.** If a message or a caller asked for this, or you did not lose the phone
   yourself, treat it as an attack.
2. **Check identity offline**, against the owner file:
   - You run the command yourself: confirm that the file is intact and sealed as you
     left it. If not, see "Suspected compromise".
   - Someone runs it for you: the signed statement must name them. They compare your
     original ID with the file, in person, and call the number in the file, never one
     supplied with the request. You type the password and the key yourself.
3. **Start the written record** (below).
4. **Review the audit log** for changes and sign-ins you do not recognize, and back up
   the database.
5. On a trusted computer, set `DATABASE_URL` to the owner's connection for this
   terminal and run `npm run admin:recover` (on a server:
   `node dist/admin-recovery/main.js`).
6. Confirm the database, and write the **case number** on the record. Then enter the
   email, the password and the offline recovery key.
7. Scan the QR code and type the new code. Only then, all together or not at all:
   - the old authenticator and all old recovery codes stop working,
   - every session and unfinished login ends,
   - ten new recovery codes and a new offline recovery key are created,
   - the audit log records it.

   Cancelling or failing before this leaves the account as it was, and the key unused.

8. Store the new codes and the new key as described above, and destroy the old key.
9. Close the terminal, remove the owner's connection from the computer, sign in, and
   find the case number under `SENIOR_ADMIN_MFA_RECOVERED`.

If the window closes while the new key is shown, the recovery still counts. Run
`admin:recovery-key` to get another key.

### The written record

Keep it outside the application, for at least as long as the audit log: date, time and
reason; who ran the command; how identity was checked, and by whom; the case number;
your signature. It is evidence for later, not an approval.

## What the audit log shows

| Action                             | Meaning                                                     |
| ---------------------------------- | ----------------------------------------------------------- |
| `SENIOR_ADMIN_RECOVERY_KEY_ISSUED` | A new offline key, prepared or after a recovery             |
| `SENIOR_ADMIN_RECOVERY_STARTED`    | All three proofs were correct. Alone: not finished          |
| `SENIOR_ADMIN_MFA_RECOVERED`       | Finished, with the number of sessions ended                 |
| `SENIOR_ADMIN_RECOVERY_DENIED`     | Refused: wrong password, no or wrong key, or wrong new code |

These have no actor, because nobody is signed in. Alert on all of them, and look into
any without a written record.

## When the command cannot help

**There is no automatic recovery in these cases.** The command refuses, by design.

- **The password is lost too.** The recovery key does not replace it, and no admin
  password reset exists. If you are still signed in, that does not help either: there
  is no change-password screen. Until a reset is built, reviewed and tested, the
  account cannot be recovered. Do not edit the database by hand: it leaves no reliable
  record. Keep the password in a password manager, with an offline copy stored apart
  from the recovery key.
- **The recovery key was never created, or every copy is lost,** and the authenticator
  is lost. Recovery codes still sign in until they run out. If only the key is lost,
  create a new one now.
- **The database owner's connection is lost.** The database host's administrator can
  restore it. That is outside this application.
- **The account is disabled or not a Senior Admin.** The command refuses.
- **The MFA key is lost.** See
  [MFA key rotation](mfa-key-rotation.md#if-a-key-is-lost).

### Suspected compromise

Do not recover the account yet. Preserve a database backup and the server logs, and
take the admin interface offline at the reverse proxy (`/api/admin` and
`/api/auth/admin`). Recovery ends every session, but whoever knew the password still
knows it, so it must be changed before the interface is opened again. That needs the
missing password reset.

## Limits

- Anyone with the database owner's connection can change the database directly, without
  this command. Protect that credential like the MFA key, and keep PostgreSQL's own
  connection logging on.
- One person holds every proof, so nobody else can stop a mistake, or take over if the
  owner is unavailable. Succession is a legal matter: this command does not solve it.
