# Customer management

All routes are under `/api`. Limits are per IP address and minute.

| Route                                       | Who                     | Limit |
| ------------------------------------------- | ----------------------- | ----- |
| `POST /auth/register`                       | Anyone                  | 5     |
| `POST /auth/verify-email`                   | Whoever holds the link  | 10    |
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

## The owner of the address chooses the password

Anyone can register any address, so registration takes no password.

1. `register` takes `firstName`, `lastName`, `email` and `phoneNumber`. The account is
   unverified and has a hash of a random secret that nobody keeps.
2. The emailed link opens `EMAIL_VERIFICATION_URL` with `#token=...`. The page asks for a
   password; it must not submit anything by itself.
3. `verify-email` takes `token` and `password`, sets that password and verifies the
   address. A link works once, for 24 hours, and only for an unverified customer. It is
   recorded as `CUSTOMER_EMAIL_VERIFIED`.

`resend-verification` sends another link and leaves earlier ones working, so asking
repeatedly cannot break the link in the owner's inbox. Using one spends them all. An
account gets at most one a minute and 5 links in 24 hours, the first included; a link
whose email failed does not count. The route also allows 3 requests per minute per IP.
Emails never contain the registered name: anyone could have typed it. "Forgot password" also works for an unverified account: it sets the password,
verifies the address and cancels any verification link.

The name and phone number are still the ones given at registration. Do not treat the
phone number as proof of identity.

## Registration and sign-in do not reveal accounts

- `register` always answers 202 with the same message. It does the same lookups for
  every address, then creates the account or sends the notice after answering. A
  failure there is only in the application log; registering again is safe.
  An existing account is not changed.
- The owner of an existing account is told that someone tried to register it, at most
  once in 24 hours, with no link or name. Disabled accounts and admins get nothing.
  Each notice is recorded as `CUSTOMER_REGISTRATION_NOTICE_REQUESTED`, which is also
  how the limit is counted.
- Signing in to an unverified customer account gives the same 401 as a wrong password.
  The web app should therefore offer "resend verification" after any failed sign-in.
- `register` does the same work before answering for every address. Perfectly equal
  response times are still not guaranteed.

## Password guessing is limited per account

These limits come on top of the ones per IP address, so changing address does not help.

| Wrong passwords                                   | Allowed per account and hour |
| ------------------------------------------------- | ---------------------------- |
| Customer and admin sign-in together               | 20                           |
| Sign-in from a browser the account has used       | 20, counted separately       |
| Current password in `POST /customers/me/password` | 10                           |

- After that the answer is 429 with `code: TOO_MANY_ATTEMPTS` and `retryAfterSeconds`,
  even for the right password. It is the same for addresses without an account.
- The hour starts at the first failure, and refused attempts do not extend it. Nothing
  is locked permanently. Signing in does not clear earlier failures.
- A browser is remembered for 90 days in the signed cookie `ceylora_device`, after a
  complete sign-in (for admins, after MFA) or after using an emailed link. It grants no
  access. It only lets the owner sign in while strangers use up the first limit.
- The cookie is bound to the current password: changing or resetting it makes earlier
  cookies worthless. Disabling the account or ending its sessions does not, although a
  disabled account cannot sign in. Admins cannot change their password yet.
- One address can use up the first limit every hour, so new browsers can be kept out for
  as long as it goes on. Existing sessions keep working. A customer can use "Forgot
  password"; an admin can ask for a sign-in link (below).
- Counts are in memory: a restart clears them. A new `JWT_ACCESS_SECRET` makes the
  server forget every browser.

### Sign-in link for admins

| Route                               | Body    | Limit per IP and minute |
| ----------------------------------- | ------- | ----------------------- |
| `POST /auth/admin/sign-in-link`     | `email` | 3                       |
| `POST /auth/admin/sign-in-link/use` | `token` | 10                      |

- The first always answers 202 with the same message, and writes only to active, verified
  admins. The link opens `ADMIN_SIGN_IN_LINK_URL` with `#token=...`. That page must wait
  for a click before it calls the second route.
- Using the link only remembers the browser. It starts no session: the password and MFA
  are still needed. It also clears the limit for remembered browsers.
- A link lasts one hour, works once and stops working if the password changes. An admin
  gets at most one a minute and five an hour. Earlier links stay valid, so nobody can
  use up the five to keep the admin out.
- Links are signed, not stored. Both steps are recorded, with the link's random id:
  `ADMIN_SIGN_IN_LINK_REQUESTED` and `ADMIN_SIGN_IN_LINK_USED`. The second record is what
  refuses the link afterwards, so it stays used after a restart and on every instance.
  Without the signature, which is never stored, the id opens nothing.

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
