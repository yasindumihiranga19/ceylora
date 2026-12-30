# Customer management

All routes are under `/api`. Limits are per IP address and minute.

| Route                                       | Who                     | Limit |
| ------------------------------------------- | ----------------------- | ----- |
| `POST /auth/forgot-password`                | Anyone                  | 3     |
| `POST /auth/reset-password`                 | Whoever holds the link  | 5     |
| `GET /customers/me`                         | The signed-in customer  | 60    |
| `PATCH /customers/me`                       | The signed-in customer  | 20    |
| `POST /customers/me/password`               | The signed-in customer  | 5     |
| `GET /admin/customers`                      | Senior and Junior Admin | 60    |
| `GET /admin/customers/:id`                  | Senior and Junior Admin | 60    |
| `POST /admin/customers/:id/activate`        | Senior Admin            | 20    |
| `POST /admin/customers/:id/deactivate`      | Senior Admin            | 20    |
| `POST /admin/customers/:id/revoke-sessions` | Senior Admin            | 20    |

## What admins see

The list shows names, status and dates, but no email address or phone number. Those
appear when one customer is opened, and every opening is recorded as
`CUSTOMER_DETAILS_VIEWED`; if it cannot be recorded, nothing is shown. The answers to
activate and deactivate contain them too, and are recorded as those actions.

`search` matches parts of names. An email address or phone number must be typed in
full, so that hidden values cannot be worked out from partial matches.

## Profile

`PATCH` accepts `firstName`, `lastName` and `phoneNumber`; `null` removes the last two.
Any other field is refused. The email address cannot be changed yet: the new address
would have to be verified before it replaces the old one, which needs a new table.

## Passwords

- **Change**: needs the current password. Every session ends, also the one in use, so
  the client must sign in again.
- **Reset**: a link works once, for one hour, and a newer link replaces it once its
  email was accepted. One account gets at most one email a minute and five an hour.
  While that limit applies, the last link still works unless it was used, so nobody can
  lock a customer out by asking for links. An email that failed does not count towards
  the five.
- A reset also marks the email address as verified: the link arrived there.
- `forgot-password` always gives the same answer, and sends the email after answering.
  A failure is therefore only in the application log.
- Admins get no email. They cannot reset a password this way.
- After a change or a reset, the customer is emailed the time and told to use "Forgot
  password" if it was not them. It contains no link or name. It is sent after the change
  is saved; if it fails, the change stands, the failure is logged and it is not retried.

`PASSWORD_RESET_URL` is the web page that receives the token as `#token=...`. It
defaults to `http://localhost:5173/reset-password`; production requires an HTTPS address.
In development the email is saved in `.dev-mail/`.

## Sessions

Starting a session, ending all of them, and changing the password or status first lock
the customer's row (`lockUser`). Refresh and logout change one session atomically. A
login that is still running when the password changes or the account is disabled is
refused, so no session escapes. Keep to this in new code.

## Database permissions

The runtime role needs access to `password_reset_tokens`: run
`database/02-grant-runtime.sql` again before starting this version with that role.
Without it, no reset email is sent and password changes fail. `03-verify-runtime.sql`
checks this permission.
