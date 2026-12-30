# Audit logging

Security-relevant events are stored in `audit_logs`. The names, targets and
allowed metadata are defined in one place:
[audit-events.ts](../src/audit/audit-events.ts).

## When a record cannot be saved

- **Changes** (`AuditService.record`): the record is written in the transaction
  that makes the change. If it cannot be saved, the change is rolled back and the
  request fails with 500. A successful change therefore always has a record, and
  no outbox is needed.
- **Refusals** (`AuditService.recordDenial`): nothing was changed, so the request
  is refused as usual and the lost record is reported in the application log.

Because of the first rule, the `audit_logs` migration must be applied **before**
this version of the application is started.

## What is never stored

Passwords, tokens, cookies, one-time codes, recovery codes, MFA secrets, request
bodies, URLs and email addresses. Metadata can only hold ids, counts, times and
fixed words; an unexpected field makes the write fail. User agents lose control
characters and long token-like runs, and are cut to 255 characters.

Refused requests are recorded only for signed-in users, once per user, route and
reason each minute per process. The next record says how many were `omitted`.

## Append-only

The application has no code or route that changes a record. Database triggers also
refuse `UPDATE` and `TRUNCATE`, and `DELETE` except as described below.

The triggers do not stop someone who owns the table, since an owner can drop them.
In production the application therefore uses a separate role with only `SELECT` and
`INSERT` on `audit_logs`, and refuses to start with more. The purge command uses the
owner's connection. See [Database roles](database-roles.md).

## Retention

- Records are kept for **at least six months**.
- Nothing is deleted automatically. The running application cannot delete records.
- An operator deletes older records with `npm run audit:purge`. It confirms the
  database, shows the cutoff and the number of records, and deletes only after that
  number is typed. Back up the database first.
- Each batch is recorded as `AUDIT_LOGS_PURGED` in the same transaction.
- The database refuses to delete anything newer than six months, even for this
  command. Changing the period needs a new migration.
