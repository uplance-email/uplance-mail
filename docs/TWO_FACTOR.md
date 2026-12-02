# Two-factor authentication

Code: `internal/auth` (`mfa.go`, `totp.go`, `passkey.go`, migrations `internal/auth/migrations`, owner `auth`),
HTTP surface `internal/accounts/twofa.go`, web `web/src/features/auth` (`MfaStep`, `webauthn.ts`) and
`web/src/features/settings/TwoFactorSection.tsx`, admin panel `web/src/features/admin/UserTwoFactor.tsx`.

## Model

2FA is **on** for an account when it has a confirmed authenticator app (TOTP) or at least one passkey. Recovery
codes (10, single use, 80 bits each, stored as SHA-256) exist only while it is on and are shown once.

| With 2FA on | Behaviour |
|---|---|
| Web sign-in | `POST /api/auth/login` checks the password and answers `200 {"mfaRequired":true,"mfaToken","methods","passkeyHosts","expiresIn"}` instead of a session. The token is not a session: 5 minutes, bound to the auth epoch, dead after 5 wrong second factors, deleted when used. Second step: `POST /api/auth/mfa/verify` (authenticator or recovery code) or `/api/auth/mfa/passkey/begin` + `/finish`. |
| Passkey-first sign-in | `POST /api/auth/passkey/begin` + `/finish`: usernameless, discoverable credential, user verification required (possession + PIN/biometry). Works without the password. |
| IMAP / SMTP / DAV | `auth.AuthenticateProtocol` accepts app passwords only. The right account password gets `auth.ErrAppPasswordRequired` (wraps `ErrInvalidCredentials`), shown as "Two-factor authentication is on: use an app password"; a wrong password gets the ordinary failure, so the text reveals nothing to someone who does not know the password. |
| Password reset (recovery mail, admin) | Does not touch 2FA. The reset endpoint answers the same `mfaRequired` challenge instead of signing in. Recovery codes are the fallback; after that only an administrator reset helps. |

Adding a further account to a browser (docs/ARCHITECTURE.md 5i) is the same sign-in with the same steps; the
session lands in the account slot the completing request names (`X-Uplance-Account`), the browser's other accounts
stay signed in, and an account already signed in in another slot gets 409 `account_signed_in` instead of a second
session.

TOTP: RFC 6238, SHA-1, 6 digits, 30 s, one step of drift either way, each code accepted once per user
(`auth_totp.last_step`). The secret is stored readable (it has to be, to verify codes), like the DKIM keys.

## Changing the setup

Every change needs a `reauthToken` from `POST /api/account/2fa/reauth`: the password and, while 2FA is on, a second
factor (code, recovery code or passkey). The token is bound to the web session and the auth epoch, lives 5 minutes and
pays for one change. So turning 2FA off, adding a method, removing one and new recovery codes all need password +
second factor once 2FA is on.

Turning 2FA on or off and removing a method bump the auth epoch (IMAP sessions end; clients with an app password
reconnect) and end every other web session. App passwords stay valid across a 2FA change; a password change revokes
them all (docs/E2EE.md). Adding a further method and new recovery codes do not. Every change is
written to the audit log (`auth.2fa.*`, `admin.user.2fa_reset`, without IP addresses) and published to the user as the
bus/SSE event `auth.2fa_changed` with `data: {change, enabled}`; a used recovery code publishes it too
(`change: "recovery_code_used"`).

## Passkeys and the web hosts

A WebAuthn credential is bound to a relying party ID, which must be the host in the address bar. The web app is at
`uplance.email`; its former hosts `mail.uplance.cloud` and `mail.casacloner.com` only redirect page loads there now
(`UPLANCEMAIL_WEB_REDIRECT_FROM`). These are unrelated domains, so **each host is its own relying party**:

- The RP ID of a ceremony is the request's `Host`, if it is one of the configured hosts; the only accepted origin is
  `https://<host>`. Other hosts get `passkeys_unavailable`. The `Host` header is not trusted beyond that lookup: the
  browser signs the real origin and the authenticator the RP ID hash, and both are verified.
- Each passkey is stored with its RP ID (`auth_passkeys.rp_id`) and is offered and accepted on that host only. Someone
  who uses both hosts registers a passkey on each.
- 2FA itself is per account: a passkey on one host turns it on everywhere. On the other host the second step offers the
  authenticator app and recovery codes and says where the passkey works (`passkeyHosts`).
- **Legacy passkeys.** The passkeys made on a former host keep working on `uplance.email` (WebAuthn Related Origin
  Requests, Chrome/Edge 128+, Safari 18+): `https://<former host>/.well-known/webauthn` answers
  `{"origins":["https://uplance.email"]}`, and the server accepts that former RP ID with exactly the origin
  `https://uplance.email`. One way only (a former host takes no other host's passkeys), never a subdomain. The second
  step picks the right one; `legacyPasskeyHosts` names the former hosts the account has passkeys for. The sign-in page
  has one button per former host (`GET /api/auth/methods` `legacyPasskeys`). Browsers without Related Origin Requests
  can still sign in once on the former host with `/login?legacy=1`, which is not redirected. New passkeys are
  registered on `uplance.email` only: on a former host `POST /api/account/2fa/passkeys/begin` and `/finish` answer
  `400 passkey_register_public_host` ("Neue Passkeys bitte auf uplance.email anlegen.").

Configured hosts: `UPLANCEMAIL_AUTH_WEB_HOSTS` (comma separated). Default: `UPLANCEMAIL_HOSTNAME`, the host of
`UPLANCEMAIL_PUBLIC_URL` and the names in `UPLANCEMAIL_ACME_DOMAINS`. The hosts of `UPLANCEMAIL_WEB_REDIRECT_FROM` are
always added (also to an explicit `UPLANCEMAIL_AUTH_WEB_HOSTS`), for signing in with their existing passkeys only.
In development `localhost` is added and `http://` origins are accepted.

## Limits

Wrong codes: 5 per 15 minutes and 30 per 24 hours per account (buckets `auth:mfa:user:<id>`, `auth:mfa:userday:<id>`),
30 per 15 minutes per client address (also counts passkey failures). Wrong passwords when confirming a change: 10 per
15 minutes per account. Like every login limit these live in memory only (`internal/auth/limits.go`) and are forgotten
on a restart. Nothing in the 2FA tables or audit entries contains an IP address.

## Administrators

- User page: 2FA state, passkeys, recovery codes left; **Reset two-factor authentication** removes everything, ends the
  user's sessions and bumps the epoch (`POST /api/admin/users/{id}/2fa/reset`). Not for one's own account.
- **Not both factors below administrator.** Support (and moderators) may reset a customer's password *or* 2FA. When the
  team reset the other one (by anyone, audit actions `admin.user.password` / `admin.user.2fa_reset`) within the last
  7 days, the second reset needs an administrator: `403 reset_needs_admin` (`domains.GuardResetPair`). One phished
  support account then cannot take an account over alone (new password and no second factor). Administrators and the
  owner are not limited; the CLI's `user 2fa-reset` counts as a reset of the 2FA.
- Instance setting `auth.require_2fa_admins`, **on by default** for every staff role (owner, admin, moderator,
  support: support can reset a customer's password and 2FA, so a staff account without a second factor is one phished
  password away from customer accounts). Only an explicit `0` turns it off; the auth migration `0002` stores `1` on
  existing installs unless an administrator had set it explicitly. Switch it on the Security page of an
  administrator, `PUT /api/admin/2fa/settings {"requireAdmins":…}`, or `uplancemail setting set
  auth.require_2fa_admins 0|1`. While on, every staff route answers `403 admin_2fa_required` for a team member
  without 2FA until they enroll; they keep their own account (an ordinary user meanwhile) and the app shows them where
  to turn 2FA on. Enrollment uses ordinary user routes and stays reachable, so the owner cannot be locked out: the
  owner turns 2FA on, or switches the rule off on the server with the CLI. Turning the setting on in the web app
  requires the acting administrator to have 2FA.
- Last resort for a sole administrator who lost every factor: `uplancemail user 2fa-reset <email>` on the server.
