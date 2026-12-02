# Encryption (zero-access storage and end-to-end mail)

Goal: the same protection model as Proton Mail. Mail is stored so that the
server cannot read it without the user, and mail between users who have keys
is end-to-end encrypted. This file is the design; the stages below are built
in order and each one ships on its own.

| Stage | What | Status |
|---|---|---|
| A | Zero-access storage. Every account has an OpenPGP key. Mail is sealed to it on arrival, and the server unlocks it only inside a session (web login, or a mail app's app password). | live (v1.2.0) |
| B | Zero-access web client. The browser derives the keys from the password and decrypts in the page. The account password never reaches the server again. | live (v1.3.0), see "Stage B" below |
| C | End-to-end sending: between users, WKD/Autocrypt for external PGP users, password-protected mail for everyone else, signatures. | live (v1.4.0): key lookup (WKD, Autocrypt), PGP/MIME sending and reading, signatures, password-protected messages, contact keys; see "Stage C: what is built" below |
| D | Hardening: image proxy and tracker removal, .onion, DANE, sealed contacts/calendars, security page, transparency report. | live (v1.3.0): image proxy, tracker removal, DANE, WKD, security.txt, transparency; later: .onion, sealed contacts/calendars |

## Threat model

What the server can no longer read (stage A):

* the data volume, backups or a copy of the database, including after seizure
  or theft: everything is sealed, and the keys are wrapped by secrets the
  server does not store;
* any account that is not logged in at the moment.

What stage A does **not** protect against: a server that is compromised
*while* the user is logged in. It sees the account password at web login and
the app password at IMAP login, and holds the unlocked key in RAM for that
session. This is the Posteo "crypto mailbox" model. Stage B removes the web
part: the password and the key are handled only in the browser. Mail apps keep
the session model by design. The owner chose that mail apps stay possible,
per account. An account that turns mail apps off is fully zero-access after
stage B.

Always visible to the server, as with Proton: envelope sender and recipients,
addresses in From/To/Cc, date, size, folder, flags, Message-ID/References (for
threading), and the attachment flag. Mail from senders without encryption
arrives in plaintext and is sealed in RAM before anything is written. The
outbound queue holds outgoing mail to non-encrypting recipients in plaintext
until it is delivered, on the LUKS volume. The same holds for mail waiting
for undo-send or a scheduled send time (`webmail_outbox`): it stays in
plaintext on the LUKS data volume until it is sent. Forwards and vacation
replies go through the queue too. Queued mail is not added to the full-text
index (`blobs.fts = 0`). The queue row keeps the subject only until the
message is done. The spam block does not store it at all: moderators see a
held message's traffic data and the automated result only, and its content
(subject, a 1,000-character excerpt, attachment names, recipients) only when
the sender allowed a review of that message; every such look is audited
(docs/TEAM.md "Held mail"). The admin alert names only the sender and the
recipient count. The notices to the sender (internal/notices) name no
content either.

**Aliases and the operator.** Hide-my-email aliases (ARCHITECTURE 5b) keep
an account unlinkable for the people the user writes to, not for whoever runs
the server. To deliver mail the server must know which account an alias
belongs to (an `addresses` row with the owner's `user_id`), so the operator,
anyone with database or root access, or a backup can always link them, and
can see the alias's mail volume in the owner's storage use. The admin UI and
admin APIs do not show that link: the queue, the spam review and the delivery
log name no user for alias mail, a transaction that lists an alias logs only
a status per recipient, and the per-user counters leave alias mail out.

**Several accounts in one browser link them for the server.** Up to five
accounts can be signed in in one browser at once (ARCHITECTURE 5i, "Several
accounts in one browser" below). Their session cookies sit in one cookie
jar, so the server can tell that these accounts are used on the same device:
`GET /api/auth/accounts` carries every slot's cookie in one request, and every
other request of any slot carries all of them too (the browser sends them
all; the server only acts as the named slot, but it receives them). Beyond
that, the same client address and timing link them as they would for any two
accounts used from one place. The app says so when an account is added; who
wants accounts unlinkable keeps them in separate browser profiles (or uses
Tor Browser's "New identity" between them).

The sealed meta (`encMeta`) and the sealed blob of a message are not
authenticated against each other: a server that is compromised could pair one
message's meta with another message's body (both still from that account).

Accounts that never sign in on the web get no key, and their mail stays
plaintext until they do (the key is made at the first complete web sign-in,
see below). The DMARC report mailboxes and the support addresses are never
keyed (see "Support" below).

## Keys

* One OpenPGP v4 key per account generation: Ed25519 primary (certify and
  sign) and a Curve25519 ECDH subkey (encrypt). Primary UID = the account's
  sign-up address; the browser adds a UID for its paired partner address
  (see "User IDs for the paired address" in stage D). Library: github.com/ProtonMail/go-crypto (server) and OpenPGP.js
  (browser, stage B). v4 + SEIPDv1 keeps the exported keys and sealed mail
  readable by GnuPG, Thunderbird and Proton.
* **Account key (AK)**: 32 random bytes per user and generation. The private
  key is stored as `AES-256-GCM(AK, serialized secret key)` in `user_keys`.
  The AK itself is stored only wrapped, once per **slot** (`key_slots`):

  | slot kind | KEK (key-encryption key) |
  |---|---|
  | `password` | Argon2id(password, salt, t=3, m=64 MiB, p=1) → HKDF-SHA256 info `uplance/kek/password/v1` |
  | `app` (one per app password) | HKDF-SHA256(app password, salt, info `uplance/kek/app/v1`). App passwords have ≥100 bits of entropy. |
  | `recovery` | HKDF-SHA256(recovery key, salt, info `uplance/kek/recovery/v1`). The recovery key is 32 base32 characters (160 bits) and is shown once. |

  Wrap = `AES-256-GCM(KEK, AK)` with the AAD `uplance-slot/v1|<user id>|<generation>|<kind>|<ref>`.
  The Argon2id parameters and salt are stored per slot, so they can change.
  The account password hash of the login check (internal/auth) uses the
  same Argon2id cost (64 MiB, t=3, p=1), so a copy of the database offers
  no cheaper target; older hashes are replaced at the next login.
* **Generations**: a password reset without the recovery key creates a new
  generation (new AK, new key). Old keys stay, still wrapped by their old
  slots, so old mail can be reactivated later with the old password or the
  recovery key. New mail is sealed to the newest active key. Decryption
  tries every key the session has unlocked.
* Accounts listed in `dmarcreports.mailboxes` are never keyed: their mail is
  machine reports that the server must parse.
* The support addresses (setting `support.addresses`, or while it is unset
  `support@uplance.cloud` and `support@casacloner.com`) are never keyed
  either (`keyring.ExemptDMARC`), see "Support" below.

## Sealed messages

* `blobs.sealed = 1`: the blob is a binary OpenPGP message (SEIPDv1, no
  compression) of the full raw RFC 5322 message, encrypted to the user's
  active encryption subkey. Sealed blobs are per user (no cross-user dedup).
  `blobs.size` is the ciphertext size, and `messages.size` stays the plaintext
  RFC822.SIZE.
* `messages.enc_meta`: an OpenPGP message containing the JSON
  `{"subject":..., "preview":...}`. For sealed messages the plaintext
  `subject` and `preview` columns are empty.
* FTS for sealed blobs indexes only sender and recipients.
* `Store.OpenMessage(ctx, m)` decrypts in RAM when the blob is sealed. It uses
  the keyring for `m.UserID` that the context carries (`crypt.WithKeyring`)
  and returns `crypt.ErrLocked` if there is none. The whole message is
  decrypted and its integrity checked before any byte is returned.
* List and read paths fill `Subject`/`Preview` from `enc_meta` when the
  context carries the keyring; otherwise they stay empty, and the web shows
  the mailbox as locked.
* Sealing happens **before** the write transaction (`Store.SealFor`).
  `Tx.AppendMessage` refuses a plaintext message for a keyed user, so no path
  can store plaintext by accident. Delivery seals per recipient after the
  spam check, sieve rules, forwarding and vacation, which still see the
  plaintext. The plaintext staging file lives in the spool dir
  (`UPLANCEMAIL_SPOOL_DIR`, default the OS temp dir, which is RAM on the
  RAM-only host), never in the data volume.
* **Existing mail** is sealed by a background job as soon as a user has a
  key. Only the public key is needed. It swaps `messages.blob_id` (UIDs and
  flags stay, so mail apps see no change) and moves subject and preview into
  `enc_meta`. Once the job has sealed something and has no more work it can
  do (the backlog is done, or only blobs that failed are left), it compacts
  the database: FTS5 `optimize` (the index is `contentless_delete`, so a
  deleted row's words stay in its segments behind a tombstone until then;
  FTS5 `secure-delete` has no effect on such a table), a WAL checkpoint,
  VACUUM and another checkpoint, with SQLite `secure_delete` on. At most
  every 6 hours. `Store.Compact` puts SQLite's temporary files (VACUUM's
  copy of the database) in `<data>/tmp/sqlite` on the data volume (`PRAGMA
  temp_store_directory`; the default would be the OS temp directory, on the
  RAM-only host a small tmpfs) and refuses to start (`ErrNoSpace`) without
  free space of about twice the database and its WAL. The "compaction needed" flag and the time of the last run
  are kept in the settings table (`sealer.compact.*`), so a restart does not
  lose them, and a checkpoint that a reader kept busy is retried after 5
  minutes.
* Search over sealed mail: sender and recipients come from FTS. Subject and
  preview are decrypted and scanned in the session. Body search decrypts the
  newest messages up to a bound (2,000 messages or 200 MB of plaintext per
  search; at most 20,000 sealed candidates per result page, see
  internal/store/sealedsearch.go). IMAP SEARCH HEADER on a header that is
  not cached decrypts within the same budget. Stage B moves search into a
  local index in the browser.
* Personal spam learning: training a sealed message needs the session's
  keyring. Without one the message is skipped. A decrypted copy sent by
  the browser trains the user's own model only (see "Marking as spam"). The Bayes table stores token
  hashes, which is a residual leak; there is no switch yet to turn personal
  learning off.

## Support (tickets are readable for the team)

Mail to a support address, and requests sent with the form on /help, are
business data that the Uplance team reads and answers. They are **not**
sealed and not end-to-end encrypted, by design, and the UI says so where
people write to support (the help page and the request view).

* Mail for a support address is taken by `delivery.Intake`
  (internal/support) before any mailbox: it never lands in an account, so
  there is nothing to seal. It passes every inbound check first; spam is kept
  as a hidden "spam" ticket.
* The tickets live in the `support_*` tables in plaintext on the LUKS data
  volume: subject, text, sanitized HTML, attachments (size-limited), the
  requester's address and name. No IP address.
* An account that has a support address (for example one made by hand
  before the desk existed) is exempt from keys like the DMARC report
  mailboxes, so a sign-in can never start sealing support mail.
* **Unverified senders.** A message joins an existing ticket by its
  Message-ID or the `+tag` address, which need the ticket's random token,
  or by the subject tag `[#id]`. The subject tag is public (it is in every
  reply the requester might forward), so it only counts when the From is
  verified (DMARC pass with aligned SPF or DKIM; local mail passes).
  Otherwise the message opens a new ticket that shows the team its sender
  as not verified, and the existing ticket is neither changed nor reopened.
* Team replies are ordinary system mail from the support address (DKIM-signed,
  queued in plaintext until delivered). A reply to a local user is sealed into
  that user's mailbox on arrival like any other mail.
* Chat notifications (Discord, Telegram) carry only the ticket number, the
  subject (cut, addresses masked), the category and a link; never a body or
  an address.

## Jobs (applications are readable for the team)

Applications sent with the form on /jobs (internal/jobs) are business data
the team reads to decide on them. Like support tickets they are **not**
sealed and not end-to-end encrypted: no account's keyring exists for them.
They live in `job_applications` in plaintext on the LUKS data volume (and in
the database backups): name, e-mail address, https links, message, posting,
time, plus the team's status and internal note. No file, no IP address, no
user agent; the form's rate limits key on the client (IPv6 per /64) in
memory only. Only administrators read them (`store.PermAdmin`); the admin
alert and the audit log name the posting and ids, never what the applicant
wrote. A second application from the same address for the same posting is
answered like a first one and not stored, so the form does not reveal who
applied. Retention (`retention.go`): deleted 6 months after the last change
once rejected, any application 12 months after its last change, and with
its posting.

## Bookkeeping (operator records, not sealed)

`books_reports` and `books_runs` (internal/books, docs/BOOKS.md) are the
operator's bookkeeping records of the Stripe account, kept for § 147 AO:
the monthly journal (gzip CSV) and its figures. Like support tickets they
are **not** sealed: no account's keyring exists for them, and the operator
must be able to produce them for ten years. They hold Stripe's
(pseudonymous) ids, amounts, dates, product names and invoice numbers;
never mail content, a customer's name, e-mail address or address. They live
in plaintext on the LUKS data volume and in the database backups; only the
owner reads them (`store.PermOwner`). The monthly report itself is a system
mail into the owner's mailbox and is sealed there like any other mail.

## Booking pages (free/busy is opt-in)

Booking pages (internal/booking, ARCHITECTURE 5i) let visitors without an
account pick a time. Calendars are sealed (stage D), so the server cannot
see when the owner is busy, and it never asks for the key.

* **Free/busy is the owner's choice, per page.** Switched on, the owner's
  browser decrypts the chosen calendars locally and uploads only the start
  and end of their busy times within the bookable window, clipped to the
  page's weekly hours widened by its buffers (merged, no title,
  location, attendees, calendar name or anything else; all-day events left
  out), when the calendar or the booking settings open, after changes and
  after unlocking. The server then knows when the owner is busy during that
  window: that is the trade-off, and the settings say so where it is
  switched on. Off (the default) or before the first upload, the page only
  avoids the owner's existing bookings, and the owner may be double-booked
  against their own calendar. Switching it off deletes the uploaded times.
* **What the server sees of a page:** its slug, title, description,
  duration, availability, zone, buffers, limits and location (they are
  public or shown to visitors, so they are plaintext), and per booking the
  slot, page, status, the iCalendar UID, the SHA-256 of the cancel token and
  the time it was made.
* **What a visitor types** (name, address, note) is sealed to the owner's
  key on arrival, before anything is written, like mail; the owner's browser
  opens it. The owner's notice (with these details and an .ics) is made and
  sealed at the same moment and kept sealed until the visitor confirms by
  mail (double opt-in); then it is filed into the owner's inbox. A request
  nobody confirms is deleted after 30 minutes with everything it held.
* **The visitor's address in plaintext:** in `booking_bookings.email`,
  with the visitor's language and time zone, until the slot is over (at
  once on cancellation, 30 minutes for an unconfirmed request), because the
  server must send the confirmation request, the confirmation, the reminder
  and a cancellation. Each of these mails sits in the outbound queue in
  plaintext until it is done: delivered, finally bounced (at most the
  queue's 5 days), or, if the spam check holds it, released or rejected
  (at most the held-mail limit, 7 days). From then on the queue row, the
  remote server's error text, the delivery log (7 days), bus events and the
  process log show only the domain (submit.SourceBooking,
  SourceBookingRequest). Encrypted backups may hold it for their rotation
  (up to six months).
* **The first mail (the confirm request)** goes to an address nobody has
  verified: it does not count against the owner's sending limits, its
  bounces do not count toward the owner's bounce flag (they go to
  `outbound:booking:<user>`; at `booking.bounce_pause`, default 5 in 24
  hours, the owner's pages take no requests until the count drops, and the
  owner and the administrators are told once), and the owner gets no
  failed/delayed events for it. The gate stays: an owner who is not active,
  suspended or flagged sends no booking mail.
* **Recipient limits and opt-outs** store an HMAC of the normalised address
  (key: instance setting `booking.mac_key`), not the address: one row per
  request for 48 hours, and opt-outs until the person undoes them with the
  same link. A request for an opted-out address is answered with
  "opted_out" (nothing held or sent): whoever types an address can learn
  that it opted out, an accepted trade-off.
* **Not stored:** the visitor's IP address or user agent (limits are in
  memory), and the confirm and cancel tokens (only their hashes; the links
  carry them in the URL fragment).

## Sessions and unlock

* **Web login (stage A)**: after the password check, the server derives the
  password KEK, unwraps the AK, and stores
  `sessions.wrapped_ak = AES-GCM(HKDF(cookie token, "uplance/session-unlock/v1"), AK)`.
  Only the hash of the cookie token is stored, so the row alone cannot unwrap
  it. Each request rebuilds the keyring, with a short RAM cache keyed by the
  session. The Argon2id derivation shares the concurrency limit of the
  password hash checks. With 2FA, the password step only unlocks: what it
  opened, and the password when a key generation is still to be made, wait
  in RAM for the second step (keyed by the challenge, for at most its
  lifetime, deleted when used). Nothing is created before the second factor
  succeeded.
* An account without a key gets one at its next complete web sign-in (or at
  sign-up). The UI then shows the recovery key once, and the account must
  confirm it has saved it.
* The active key always opens with the current password: when a sign-in's
  password (accepted by the password check) does not open the active
  generation, for example after a password synced by the Poste.io importer,
  a new generation is made, and the generations it does open stay unlocked
  in the session. Concurrent first sign-ins make one generation (the write
  transaction checks the active key again).
* `POST /api/keys/unlock {password}` re-unlocks a session that has no
  wrapped AK, for example one that existed before the upgrade.
* **Password change**: re-wrap the password slots of the generations the
  session or the old password opened. **Self-service reset** (recovery
  email): the recovery key, if given, re-wraps the generations it opens.
  When the active generation is not among them, a new generation is
  created, and the old mail stays locked until it is reactivated.
  Both revoke **every** app password with its `app` slot, in the
  transaction that stores the new credential (`auth.Service.SetPassword`,
  `SetAuthV2`, `ResetPassword`, `ResetAuthV2`), and bump the auth epoch,
  so connected mail apps end and need a new app password. A password
  change is what a user does when someone else may know the password, and
  an app password made by that person signs in without the second factor
  and opens the mailbox through its own slot; it must not outlive the
  change (as with Google, there is no opt-out). The reset also ends every
  web session in that transaction. The one-time switch of an account to
  sign-in v2 at a sign-in (`keyring.Service.SwitchV2`) is no password
  change and keeps the app passwords; so does the upgrade of a legacy hash
  after a sign-in.
* **Reset by someone else** (an administrator, a domain owner, or
  `uplancemail user passwd`; `keyring.Service.ResetByOther`): a new
  generation under the new password whose recovery key nobody sees; the
  user is asked to make one. The generation is marked `user_keys.by_other`.
  Whoever set the password knows it. Three audit rounds found one setting
  after the other that such a person could change before the user changed
  the password, and that would bring the account back to them later: a
  recovery email, forwarding, filters, an authenticator app, then push
  subscriptions, domain admin grants, domain alias forwards, the identity's
  Reply-To, vacation replies, signatures, contact keys, ... A list of things
  to undo never ends. So the account is closed instead, until the user has
  set a password of their own.
  - **Password change required** (`users.password_change_required_at`,
    `store.User.PasswordChangeRequired`). Every reset by someone else sets
    it, for administrators' accounts and accounts that are never keyed
    (exempt) too, in the transaction that sets the password: there is no
    moment in which the new password opens anything else. While it is set:
    - a web sign-in still succeeds (with the second factor, if the account
      has one); its answer and `GET /api/me` carry
      `passwordChangeRequired: true` and `passwordResetAt`;
    - the session may use only the allow-list in `internal/httpapi`
      (`passwordChangeRoutes`): `GET /api/me` and `GET /api/session`, `GET /api/keys/slots` (the
      key material the browser re-wraps), `POST /api/auth/password` (the
      change itself, with the new account key made in the browser when the
      active generation is `by_other`, below), `POST /api/auth/prelogin` and
      `POST /api/auth/logout`. Every other User and Admin route, of every
      module (mail, settings, aliases, domains, admin, support, news, push,
      calendar and contacts, keys, the reset notice, the event stream),
      answers 403 `password_change_required`; a Public route sees no session
      at all. The check is in the router's auth wrapper, not in the modules,
      so a route added later is covered without anyone thinking of it; a
      test walks the registered route table (`internal/e2e`,
      `TestPasswordChangeRequiredEveryRoute`). An open event stream ends;
    - IMAP, SMTP submission and CalDAV/CardDAV refuse every login
      (`auth.Service.AuthenticateProtocol`), also with a credential that
      would otherwise work. The answer, its cost and its count are those of
      a wrong password, so the refusal is no oracle, not even for whoever
      knows the password. Long-lived protocol sessions see the account as
      not active (`store.Store.AuthState`) and end; the reset bumps the auth
      epoch anyway. That covers IMAP and DAV on every command and SMTP
      submission before every MAIL, RCPT and DATA: a connection that logged
      in before the reset (or before a password change, a suspension or the
      revocation of its app password) gets `421 4.7.0` and is closed, with
      the same text for every reason;
    - the clients remembered as known to the account (in memory; they skip
      the per-account login limit) no longer count from the reset on, also
      when the CLI made it in another process; they are forgotten again when
      the state ends.

    The web app shows only "Neues Passwort festlegen"
    (`features/auth/PasswordChangeRequired.tsx`): that an administrator
    reset the password and when, the password they were given, the new one
    twice with its strength, then the new recovery key. After it come the
    reset notice (below) and the app.

    The state ends with the user's own password change
    (`auth.Service.SetAuthV2` or `SetPassword`) and with the user's own reset
    by email link: both are the user's actions, and neither sets it. A
    change made by whoever set the password ends it too; see the residual
    risk.
  - **A new key at the user's own change** (`keyring.PasswordSlots`,
    `Material.activeByOther`). While the active generation is `by_other`, its
    private key was made where someone else could see it (by the server at
    the reset). Re-wrapping it would keep all future mail sealed to that key.
    So a password change while the active generation is `by_other` must
    carry a new generation made in the browser (`setup` in
    `POST /api/auth/password`: key, sealed private key, a password slot
    under the new salt, a recovery slot). In one transaction it becomes the
    active key, and the `by_other` generation keeps a password slot under
    the new password: the mail sealed to it during the reset stays readable
    with the new password, like every re-wrapped generation. A change without
    the new key is refused (409 `new_key_required`). The browser shows the
    new recovery key once. A reset by email link that opens a `by_other`
    active generation with the recovery key leaves that generation out of the
    re-wrap instead: it keeps its slot under the password set by someone
    else, and the browser makes the next generation right after the sign-in
    (`needsSetup`).
  - The active generation and its mark are checked again inside the
    transaction that stores a password change: a "revoke all" or another
    reset between preparing and writing it is answered with 409
    `generation_changed` ("reload and try again"); nothing is written.
  - **The cleanup stays, as defence in depth** (`store.Tx.DropByOther`,
    `DropSinceReset`, `DropChangesSince`). With the restricted state nothing
    can be made in the window, but the user's own change (and the reset by
    email link while a generation is still `by_other` or a keyless account
    still carries `keys.resetByOther`) still drops what was made since the
    reset, counted from it (user setting `keys.resetAt`, kept after the
    notice): every recovery slot made since (that of the generation itself
    included; the user is asked for a new recovery key), every app password
    (with their slots) and every passkey; a recovery email set since
    (`users.recovery_email_at`); forwarding addresses added since
    (forwarding goes off when none is left); filters with a forward action
    added or changed since (turned off, not deleted); an authenticator app
    set up since (the user is told at the next sign-in, `keys.totpRemoved`);
    every pending emailed link of the account; and every push subscription
    made since. Every other web session ends with the password change
    itself, and every push subscription it made with it (below). The mark
    is cleared.
  - **The notice** (`keys.resetNotice`, `GET`/`POST /api/keys/reset-notice`,
    `features/keys/ResetNotice.tsx`). Every reset by someone else records its
    time. The notice comes after the password change, at every sign-in until
    the user answers: "Dein Passwort wurde am … von einem Administrator
    zurückgesetzt." with what was made or changed since and is still there
    (after the cleanup, normally only this browser's session). "Alle
    widerrufen" deletes all of it (except this session), undoes the account
    changes above, ends the IMAP sessions, and marks every generation made
    since as `by_other`, so the next password change makes a new key.
    "Verstanden" closes it. It can be neither read nor answered while the
    password change is required: the routes refuse it, and
    `keyring.Service.AnswerResetNotice` refuses it once more
    (`ErrPasswordChangeRequired`). Whoever set the password can no longer
    close it in the user's name.
  - **Residual risk.** The first person to use the password set by someone
    else owns the account: whoever changes it first, the user or the person
    who set it, chooses the next password. If that is not the user, the user
    can no longer sign in with the password they were given, notices it,
    and contacts the administrator, who resets again. Until then that person
    can read what the account's keys open in the browser (the key material
    is on the allow-list; the private keys open with the password they set)
    and, after their change, use the account like the user; nothing on the
    server can tell them from the user. What the restricted state takes away
    is the quiet path: using the window without taking the account over,
    and planting something that outlives the user's own change.
  - The reset itself deletes **every** app password of the account (with
    their slots), as a self-service reset does: one made with the old
    password must not outlive it. Web sessions end too, except the one of
    whoever made the reset, and every push subscription with them.
  - An account without a key gets none at that reset, but is marked (user
    setting `keys.resetByOther`): a key made before the user's own change
    would be `by_other` as well. While the password change is required the
    browser makes none (the key setup is not on the allow-list); the user's
    own change clears the mark, and the next sign-in makes the user's key.
* **Push subscriptions** (`notify_push_subs.session_id`, internal/notify).
  A subscription belongs to the web session that made it (the session's
  id, the hash of the cookie token, as `sessions` stores it). It is deleted
  when that session ends: sign-out, revoke, "sign out other sessions", a
  password change or a reset that ends other sessions (a trigger on
  `sessions`); a session that only expired gets no pushes until the prune
  deletes it. Rows from before the column existed are deleted by the
  upgrade itself (notify migration 0002); the web app registers the
  browser's subscription again on its next load, now bound to its session
  (`syncPush` in web/src/api/session.tsx: only one that predates the
  binding or that the server still has, and only while notification
  permission is granted). Rows whose session is gone are deleted at the
  user's next auth epoch bump (every password change and reset bumps it).
* **App passwords**: creating one needs the account password (already the
  case), and the AK gets an `app` slot. Deleting the app password deletes its
  slot. IMAP login with an app password unwraps that slot for the
  connection. A new app password is announced by mail to the account's
  address and to its confirmed recovery address (name and time only,
  `accounts.notifyAppPassword`), so one made by someone else does not go
  unnoticed. A password change or reset revokes them all (above).
  Each app password names the protocols it signs in to (`scopes`: `imap`,
  `smtp`, `dav`; migration 0015, older ones keep all three). One used for
  another protocol fails like a wrong password, so an app password given to
  a calendar app does not open the mailbox over IMAP. The scope is a server
  check: the app slot itself unwraps the same AK whatever the scope.
* **Mail apps off** (per account): protocol logins are refused, and every app
  password and its slot is deleted; the auth epoch moves in the same
  transaction, so connected mail apps end at once.
* IMAP login with the account password still unlocks through the password
  slot in stage A. Stage B refuses it for keyed accounts, because the server
  could otherwise derive the browser's KEK.

### Several accounts in one browser

Each account signed in in a browser has its own slot, its own web session and
its own session cookie (ARCHITECTURE 5i). For the keys:

* **The server side is per session, as before.** `sessions.wrapped_ak`, the
  RAM keyring cache and `sessions.client_box` belong to one slot's session.
  A request acts only as the slot it names, so its keyring is that session's
  and no other; the CSRF token compared is that session's too.
* **The page side is one account per page.** A page acts as one slot for its
  whole life; switching accounts loads the page again. The keyring, the
  decrypted mail and metadata, the search index and the workers exist in one
  account's page only, and a page refuses key material for another user id
  than its session's (`fetchMaterial`). An answer the server gave as another
  slot than the page names is refused before it is used (`account_mismatch`).
* **Reload keys per account.** K is kept per user id
  (`sessionStorage uplance.k.<userId>`). An account that was unlocked in a tab
  is unlocked again when the tab switches back to it (its K and its session's
  box are still there), under the same rule as a reload: only while the
  device option "stay unlocked on reload" is on, never after the tab was
  closed. Signing one account out removes its K and its server box only;
  "Sign out of all accounts" removes every K and ends every slot's session.
* **What the server sees** additionally: that the accounts are signed in on
  the same device (one cookie jar, see the threat model), and for the account
  menu each slot's address, display name and inbox unread count, read without
  extending any session. Nothing else is shared between the slots.

## Stage B: zero-access web client (design)

The browser uses four libraries:
- `openpgp` (OpenPGP.js v6);
- `hash-wasm` for Argon2id;
- `postal-mime` for MIME parsing;
- `dompurify` for HTML sanitizing.

The CSP allows `'wasm-unsafe-eval'` and `worker-src 'self'`. Heavy work
(Argon2id, decrypting many messages) runs in a Web Worker so the page stays
responsive. The unlocked keys live only in `web/src/crypto/keys.ts`
(`getKeyring`, `setKeyring`, `onKeyringChange`, `requestUnlock`).

**Trusted Types (v1.4.3).** The app's document holds the unlocked keys, so
HTML from a message must never be written into it unchecked. The CSP has
`require-trusted-types-for 'script'` and a fixed list of policy names
(`internal/httpapi/spa.go`, kept in step with the web app by
`TestTrustedTypesPoliciesMatchWebApp`). In browsers that enforce it, every
HTML or script-URL sink refuses a plain string; each policy belongs to one
module (`web/src/lib/tt.ts` lists them):
- **HTML for the app's document** (the compose editor, its signature slot,
  pasted HTML): only `trustedQuoteHtml` in `crypto/sanitize.ts`, which
  trusts nothing but `sanitizeQuoteHtml`'s output.
- **Message frames:** only `SandboxedFrame` (`features/mail/SandboxedFrame.tsx`),
  as the srcdoc of its own iframe without `allow-scripts` or
  `allow-same-origin`. The trusted value lives only while the frame is
  shown.
- **Inert parsing** (`parseInert`), **the icon sprite** (a build-time
  constant) and **one Turnstile URL**, each with its own policy.
- **Script URLs:** the default policy lets only our own `/assets/*.js` and
  `/sw.js` through (Vite's workers, the service worker); there is no
  default for HTML.

What the browser refuses is reported to `POST /api/csp-report` and logged by
shape only: directive, blocked kind, our script file with line and column,
and the page's first path segment. Never the sample, which can be message
text, never a query, and no address.

### Sign-in v2 (the password stays in the browser)

- **Prelogin.** `POST /api/auth/prelogin {login}` answers `{version, salt, kdf}`.
  - `salt` is the account's `users.auth_salt` (16 random bytes, base64).
  - `kdf` is the JSON of `crypt.KDF` (argon2id, 64 MiB, t=3, p=1).
  - Unknown logins get a deterministic fake salt (an HMAC of the login under a
    server secret) and the same shape, so prelogin does not reveal which accounts
    exist. The HMAC is over the login in the form the account lookup reads it
    (`auth.canonicalLogin`: an account number canonical, an address through
    `store.SplitAddress`, i.e. lowercase, trailing dot dropped, IDN as
    punycode; the domain of a paired platform domain folded to one of the
    pair, `auth.Service.foldLogin`, so name@uplance.cloud and
    name@uplance.email are one login): every spelling that names one account
    answers alike, for unknown logins too. The same form keys the login limits and the
    per-login backoff of unknown logins ("ghost" buckets, which a key flood
    evicts no sooner than the buckets of real accounts).
  - `version` is always 2, also for an account still on the password hash
    (which answers its real `auth_salt`), so prelogin does not tell v1 from v2.
  - `kdf` is always written the same way (`crypt.KDF` re-serialized, never
    the stored text as is); a stored record that is not Argon2id answers the
    password default.
  - The `kdf` of an unknown login is one of the parameter sets accounts
    actually answer with (`auth.Service.kdfsInUse`: v2 accounts their stored
    `auth_kdf`, all others the current default), picked per login by
    weighted rendezvous hashing under the same server secret and weighted by
    the number of accounts on each (`auth.pickKDF`). Once the instance KDF is
    raised, the parameters of older accounts therefore do not mark them as
    existing: every answer is as likely for a made-up login as for a real
    one. The mix is cached for ten minutes. Residual: when the mix changes
    (a new default, accounts moving), a few made-up logins change their
    answer while a real account keeps its own until its password changes;
    rendezvous hashing keeps that to the logins that must move. Stored
    parameters are not raised at sign-in: the browser derives the master
    key, so new parameters need new key material (a password change).
- **KDF bounds in the browser** (`web/src/crypto/kdf.ts` `checkKDF`). Every
  Argon2id parameter set comes from the server (prelogin, slots, recovery
  tokens, the password page of a secure message), so the browser checks it
  before it derives anything: t 3–10, m 64 MiB–1 GiB, p 1–8, algorithm
  argon2id. The floor is what every account and password message uses; the
  ceiling keeps a tab from hanging. Anything outside is refused
  (`WeakKDFError`, shown as a field error) and nothing is derived or sent.
- **Never the password again once on v2** (`web/src/crypto/unlock.ts`). A
  server could answer 409 `password_required`, or key material with
  version 1, to make the page send the password itself. Once a browser has
  seen an account on v2 (a v2 sign-in, v2 key material, or a session that
  says so), it remembers that in `localStorage` per login and per user id,
  as a SHA-256 of `uplance/seen-v2|<id>` (not a secret, and no login in
  clear), and from then on refuses every password path for that account:
  a `password_required` answer or v1 material is a field error, and the
  password is not sent. An account really still on v1 is one this browser
  never saw on v2.
  - **The account must be the tab's own.** A server could answer
    `/api/keys/slots` with v1 and a user id this browser never saw. In a
    signed-in tab, material of any other user id than the session's (or the
    keyring's) is refused, v1 or v2. v1 material is refused as well whenever
    the tab holds a keyring (only v2 makes one), the session says v2, or
    this browser has seen **any** account on v2 (`uplance.v2.any` in
    `localStorage`). So in a signed-in tab, the password goes to the server
    only for a session from before stage B in a browser that never used v2;
    signing out and in again switches such an account at the sign-in.
  - **Every password path asks first, in every profile.** The switch at
    sign-in (`password_required` for a login this browser never saw on v2),
    the unlock of a session from before v2 and the v1 re-auth calls
    (`credential`, password change, app password, recovery key) all go
    through `allowPasswordPath`: the web app shows a warning dialog every
    time, also in an empty profile (new device, private window, cleared site
    data), saying that the server asks for the password itself, that this is
    only right for an account still on the old sign-in, and that Cancel
    sends nothing. The dialog is the app's own (`crypto/keys.ts`
    `requestConfirm`, installed by `UnlockDialog.tsx`), never
    `window.confirm`, which some webviews answer with false without showing
    anything; with no dialog installed the path is refused. Refusing
    outright in the web app would lock the accounts still on v1 out for
    good; asking keeps a lying server from getting a password silently.
  - **Only `unlock.ts` sends a secret.** The unlock dialog never posts the
    password or the recovery key itself and never trusts the session's
    `authVersion`: it calls `unlockWithPassword` (v1 or v2 is decided from
    the key material, through the checks above) or `unlockWithRecoveryKey`,
    which opens the recovery slots in the browser for every account, v1
    included (they are HKDF slots), so the recovery key is never sent.
    `src/crypto/nosecrets.test.ts` fails when another module puts a
    password or recovery key into an API body (the pages that set a
    password for *another* account are listed there by name), and ESLint
    refuses `confirm`/`alert`/`prompt`.
  - **The desktop app never sends the password** (`VITE_DESKTOP` build). It
    pins its own copy of the client, so a status code must not undo that:
    every v1 path is a hard error that says the server asked for the old
    sign-in, and nothing is sent. An account still on v1 switches once in
    the web app.
  - **Residual risk while the v1 path exists.** A user who confirms the
    dialog for an account that is in fact on v2 hands a lying server the
    password (and with it every key generation the password opens). The
    dialog is the only barrier in the web app; the web app is also exposed to
    a server that ships other JavaScript, so this adds little there. The
    path goes away once no account needs it ("Retiring v1" below).
  - Residual oracle: an `{login, authKey}` sign-in of an account still on v1
    answers 409 `password_required` (the browser then sends
    `{login, password, authKey}`, see below). That answer tells that the
    account exists and is on v1, but only behind the login rate limits: it is
    counted like a failed attempt (per client and account, and per account).
- **Derivation.** The browser computes `master = Argon2id(password, salt, kdf)`
  once, then two keys from it:
  - `authKey = HKDF-SHA256(master, salt, "uplance/auth/v2")` (32 bytes);
  - `kek = HKDF-SHA256(master, salt, "uplance/kek/password/v2")`.
- **v2 sign-in** sends `{login, authKey}`. The server compares `sha256(authKey)`
  with `users.auth_verifier` in constant time. Rate limits, 2FA, account numbers
  and "email web sign-in off" are unchanged.
- **Switching from v1 to v2** happens once per account, at its first sign-in
  after stage B.
  1. The browser sends `{login, authKey}`, gets 409 `password_required`, asks
     the user (see above; the desktop app refuses), and sends
     `{login, password, authKey}`.
  2. The server checks the old hash and stores the verifier.
  3. It re-wraps every password slot the old KEK opens under the v2 KEK (slot
     kdf `{"alg":"v2"}`, salt = `auth_salt`).
  4. It clears `password_hash` and sets `auth_version = 2`.

  This is the last time the server sees that password. With 2FA the switch
  waits for the second factor: the password step keeps the password and the
  auth key in RAM with the challenge (its TTL, deleted on use or expiry, never
  on disk), and the switch runs after the second step.
- **No way back to v1.** A v1 password hash is never stored for a v2 account
  (`store.ErrAuthV2`): the old reset form (a password without `authKey`) is
  refused with 409 `reset_needs_v2` before the link is used up, and a password
  change must come as v2. Only the DMARC report mailboxes stay on v1 by
  design (`SetExemptPassword`).
- **What the browser gets back.** The sign-in answer (after the second factor,
  if any) carries the password slots `[{generation, wrapped}]` and the private
  keys `[{generation, fingerprint, sealedPrivate}]`, base64.
  - The browser unwraps the AKs with `kek` (AES-256-GCM, AAD `crypt.SlotAAD`).
  - It opens each private key with AAD `crypt.PrivateAAD` and reads it with
    OpenPGP.js.
  - The AAD strings must match internal/crypt byte for byte.
- **No server-side unlock.** A v2 web session leaves `sessions.unlock` empty,
  so the server cannot decrypt anything for it.
- **Surviving a reload.**
  - The browser makes a random 32-byte key K and keeps it in `sessionStorage`.
  - It uploads `AES-GCM(K, AKs)` with `PUT /api/keys/client-unlock`, stored in
    `sessions.client_box`, and fetches it back on reload (`GET`).
  - The server alone cannot open the box, and the tab alone does not hold the
    AKs in clear. Sign-out deletes both.
  - **Trade-off.** `sessionStorage` is not RAM only: Chrome and Firefox write
    it to disk for session restore. Whoever copies a device while the tab
    is open (or restorable) gets K, and with the session cookie from the
    same profile the box, so the AKs, without the password. That is why it
    is an option per device: Settings → Encryption → "Beim Neuladen
    entsperrt bleiben" (`uplance.reloadUnlock` in `localStorage`, default
    on). Off: no K is kept, the server's box is deleted at once, and a
    reload asks for the password. Wrapping K with a non-extractable
    WebCrypto key does not help here: to survive a reload that key would
    have to be stored in IndexedDB, which is on disk too.
  - A new tab asks for the password through the unlock dialog.
    `GET /api/keys/slots` returns the slots and keys, and the browser derives
    everything locally.
  - The unlock dialog also takes an earlier password: older v2 slots under an
    earlier salt, and stage A slots (kdf argon2id, with their own salt and
    parameters, KEK = HKDF(Argon2id(password), salt, `uplance/kek/password/v1`)
    as `crypt.DeriveKEK`). Or the recovery key: the material carries the
    recovery slots (`recovery: [{generation, salt, kdf, wrapped}]`), opened
    with HKDF info `uplance/kek/recovery/v1` over the normalized key. What
    opens is added to the tab's keyring.
- **Sign-up v2** takes two steps.
  1. The account is created with `{authKey, salt}`. No password is sent.
  2. The browser generates the key (OpenPGP.js, Ed25519/Curve25519 v4, UID = the
     address), the AK and the recovery key. It calls
     `POST /api/keys/setup {fingerprint, publicKey, sealedPrivate, slots: [password, recovery]}`.

  The server checks that the public key parses, that the fingerprint matches and
  that the UID holds the account's address. An existing v2 account with no
  active key (after a Retire, or an old account) uses the same setup endpoint.
  A sign-up without `authKey` (a password, the former v1 sign-up) makes no
  account: 400 `needs_v2`.
- **The address a new key certifies** (`unlock.ts` `confirmCertifiedAddress`).
  The UID of a key made in the browser, and the decision that a new
  generation is due (`needsSetup`, `activeByOther`), come from the server.
  The browser makes the key without asking only when that address is the
  one the user typed (the address picked at sign-up, or the sign-in login
  when it is an address, canonical). Otherwise (sign-in with the account
  number, setup link, reset link, password change after a reset by someone
  else) it shows the address to be certified and goes on only after the
  user confirms it in the app's dialog; Cancel makes no key and the
  mailbox stays locked. The server's value is checked strictly first
  (`strictAddress`: printable ASCII only, no spaces, line breaks or
  look-alikes such as the Kelvin sign that case folding would merge, a
  plain addr-spec), and exactly that checked value is what the key
  certifies.
  Residual risk: a user who confirms without reading still certifies what
  the server named, and a lying server can still force a new generation
  (the dialog makes that visible, it does not prevent it). The paired UID
  path (`uids.ts`) derives the partner address itself.
- **Account creation** by someone else (admin panel `POST /api/admin/users`,
  a domain owner's `POST /api/domains/{id}/mailboxes`, CLI `user add`) never
  makes a v1 account either. The account is made *waiting for its setup*
  (`store.CreateUserParams.PendingSetup`, `store.User.SetupPending`):
  `auth_version` 2, a random `auth_salt` and the keyring's KDF, no
  `auth_verifier`, no password hash. Nothing signs in to it: a web sign-in
  compares against a dummy verifier and fails like a wrong key
  (`auth.checkVerifier`), protocol sign-ins fail like any v2 account's,
  and prelogin answers its real salt and KDF like any v2 account's. Then one
  of two (`setup`, default `link`):
  - **Setup link** (`link`): a single-use token (`accounts_tokens` kind
    `setup`, stored as sha256 with the issuer's user id, 7 days,
    `store.Store.NewSetupToken`; a new one revokes the older) whose URL
    `/setup#<token>` is answered once, to whoever made the account (never
    mailed to the new address, which nobody reads yet). The token is the
    URL fragment, which browsers never send: it reaches no server, proxy or
    log; the page reads it and takes it out of the address bar. The page asks `POST /api/auth/setup/check {token}` (limited
    like the reset link; the token is in the body, never in an API URL) and
    derives as at sign-up v2; `POST /api/auth/setup {token, authKey, salt,
    kdf}` sets the credential only while the account has none
    (`store.Tx.CompleteSetup`, else 409 `setup_done`) and signs in. The key
    is made in the browser after that (`NeedsSetup`), with its recovery key
    shown once. Whoever made the account never knows the password; whoever
    holds the link before the user does gets the account, which is why the
    page says to hand it over privately. A new link:
    `POST /api/admin/users/{id}/setup-link` (administrators, rank rules as
    for any change) and `POST /api/domains/{id}/mailboxes/{uid}/setup-link`
    (the domain's owner only, 403 `owner_only` for a delegated domain
    administrator: a new link revokes the one the owner handed over and
    gets its holder the account without any `by_other` mark). The audit
    entry of a new link names who had issued the one it replaced.
  - **Mail before the setup.** The address receives mail from the moment
    the account exists. Until the setup there is no key, so that mail is
    stored unsealed (the keyless path, as for any account without a key),
    and whoever completes the setup (or signs in with the initial
    password) reads it. Hand the link over before the address is given out.
  - **Initial password** (`password`): `keyring.Service.SetInitialByOther`,
    ResetByOther's logic for an account still waiting for its setup:
    whoever set the password knows it, so the account is v2 with that
    password, marked `by_other`, and in "password change required" (see
    "Reset by someone else"). A setup link used meanwhile wins: the first
    password is written only while the account still has none, checked in
    the transaction that writes it (`store.Tx.TakeSetup`), which also
    revokes the account's setup links; otherwise 409 `already_set_up`
    (admin panel, domain owner) or an error (CLI), and nothing changes.
  Accounts that still make or keep a v1 credential on purpose, and the only
  ones (`store/v1guard_test.go` keeps the list): a Poste.io import with a
  supported hash (`internal/importer`; mail apps keep working, the first web
  sign-in moves it to v2) and the CLI's `user add -password-hash` (the same,
  with a warning), and the exempt accounts (DMARC report mailboxes) whose
  password someone sets (`store.SetExemptPassword`). An import without a
  supported hash makes an account waiting for its setup. Existing v1
  accounts stay as they are (and the 409 `password_required` switch with
  them) until the owner decides otherwise.
- **Retiring v1.** "Still on v1" is an account that switches at its next
  web sign-in: `auth_version < 2` with a password hash
  (`store.SignInV1Where`), leaving out the exempt accounts
  (`keyring.ExemptUserIDs`: DMARC report mailboxes and support addresses,
  which stay on v1 by design and never need the switch). Accounts waiting
  for their setup are on v2 already and are not counted. The owner sees the
  number on the admin overview (`GET /api/admin/stats` `signInV1`,
  administrators; the line links to the users list filtered with
  `?signin=v1`), and `uplancemail user v1` lists them with their last web
  sign-in (`users.last_login_at`, set only when a web session opens). The
  switch stays as long as that number is above 0: removing it would lock
  those accounts out of the web app. Once it shows 0, the 409
  `password_required` path (`internal/auth` and the browser's `signIn`),
  `httpapi.switchV2` / `keyring.Service.SwitchV2` and the v1 web sign-in
  code can be removed. The v1 password check itself stays for the exempt
  accounts' protocol logins and for future imports (`AllowV1`), unless
  those go too.
- **Password change v2.** The browser derives again with a new salt and
  re-wraps the AKs. It sends `{oldAuthKey, newAuthKey, newSalt, slots}`. The
  by_other rule still applies: a generation made by someone else loses its
  recovery slot and what was made since the reset; while the active
  generation is `by_other`, the browser also sends `setup`, a new generation
  made here, which becomes the active key (see "Reset by someone else").
- **Reset by email link.**
  - With the recovery key: the browser unwraps the recovery slot (salt and
    wrapped AK come with the token) and re-wraps the AK under the new password.
  - Without it: the account is reset, and the browser runs setup again, which
    makes a new generation.
- **Admin and domain-owner resets** still send the new password, since whoever
  sets it knows it anyway. The server derives master, verifier and KEK the same
  way and makes the new generation with ResetByOther.
- **App passwords.**
  1. The server still generates the secret, because IMAP needs it.
  2. The browser receives it once and wraps the AKs under
     `HKDF(normalized app password, salt, "uplance/kek/app/v1")`.
  3. It uploads the app slot (`PUT /api/keys/app-slots/{id}`). The server
     cannot check the slot, so it takes it only for an app password that has
     no slots yet and was created within the last 10 minutes; anything else is
     409 `app_slots_closed`.
- **Protocol sign-ins** (IMAP/SMTP/DAV) on a v2 account accept app passwords
  only. The server has nothing left to check an account password against, and
  it must never be able to derive the browser's KEK. Anything else fails
  exactly like a wrong password of an unknown account: the same generic answer
  (IMAP NO [AUTHENTICATIONFAILED], SMTP 535 5.7.8, DAV 401), counted against
  the login limits and with the same Argon2id cost, so a mail client cannot
  tell whether an account exists or is on v2. A v1 account whose stored hash
  is cheaper than that (an imported `$6$` or bcrypt hash, an Argon2id hash
  from an older cost profile) pays the dummy Argon2id on top of its own
  check, right password or wrong (`auth.fullCostHash`), so it answers as
  slowly as a login that names no account. The hint to use an app password
  is in that generic text and in the web app.
- **Re-authentication** (2FA settings, the mail apps switch, a new recovery key)
  sends an authKey instead of a password.

### Reading in the browser

- **Lists.** For sealed messages the server returns `encMeta` (base64) and
  `sealed: true`, with empty subject and preview. The browser decrypts each meta
  and caches it in memory for the tab.
- **Reading a message.** `GET /api/mail/messages/{id}/raw` returns the stored
  blob, sealed or not.
  1. The browser decrypts it and parses the MIME with postal-mime.
  2. It sanitizes the HTML with DOMPurify under a strict allow-list: no scripts,
     forms or event handlers, and remote content blocked until the user allows it.
  3. It shows the message in the existing sandboxed iframe. Attachments and cid
     images become blob URLs. Attachment blobs are typed
     `application/octet-stream` unless the type is PNG, JPEG, GIF, WebP or
     PDF, so a sender's type cannot make the browser render active content;
     the download filename stays.
- **Remote images and trackers.**
  - The message frame never gets a remote URL, nor a link to our image
    proxy. Both sanitizers (the browser's and the server's) hold every
    remote image back as a placeholder `<img data-remote="i">`, where `i`
    is its index in the message's `remoteUrls` (each URL once, at most 500;
    the server answers them in `GET /api/messages/{id}` as `remoteUrls`).
    The frame document has its own CSP, `default-src 'none'; img-src data:;
    style-src 'unsafe-inline'`, so it cannot request anything, not even
    from our own origin.
  - Only when the user clicks "Bilder laden" does the app page (not the
    frame) load them (`clientmsg.ts` `loadRemoteImages`): it sends the URLs
    to `POST /api/proxy/sign` (one call, at most 100 images per message),
    fetches each signed link itself with the session cookie
    (`credentials: 'same-origin'`, 4 at a time, the proxy's limit per user,
    paced to its default rate of 60 at once and then 2 a second; 429/503
    are retried a second apart), at most 40 MB for all images of the
    message, and turns each answer into a `data:` URL. The rest of a
    message with more than 100 images stays placeholders. The placeholders
    are filled with those (`sanitize.ts` `withRemoteImages`) and the frame
    is rendered again. They are `data:` and not `blob:` URLs: a frame with
    an opaque origin cannot load the page's blob: URLs (checked in Chrome).
    They live only in the view's state and go with the message or the
    reader; the HTML kept for replies keeps the placeholders, so quotes
    never carry them.
  - CSS backgrounds stay blocked (no `url()` survives, see below): a
    newsletter shows without its background images, also after "Bilder
    laden".
  - Tracking pixels (1×1 or invisible images, known tracker hosts) are dropped.
  - Tracking parameters are removed from links (`utm_*`, `fbclid`, `gclid`,
    `mc_eid` and similar).
- **CSS in the frame** (`sanitize.ts` `cleanCss`). Style sheets and style
  attributes lose comments, escapes, `@import`, `@font-face`, `expression()`,
  `-moz-binding` and every function that loads something (`url()`, `src()`,
  `image()`, `image-set()` and `-webkit-image-set()`, `cross-fade()`,
  `element()`, `paint()`, with any prefix: their names are spoiled, so the
  declaration is dropped), and quoted strings in properties that take an
  image; style attributes also lose positioning and the like.
- **HTML in the app's own document** (`sanitizeQuoteHtml`): quoted replies
  and forwards in the compose editor, signatures and pasted HTML. There CSS
  would restyle the whole app and requests carry the session cookie, so the
  profile is stricter than the frame's: no `<style>`, no `class` or `id`
  (only the editor's own signature slot `mc-sig` where asked), inline styles
  only from a short list (colours, font weight and style, text decoration
  and alignment, margins, paddings, borders) with plain values (words,
  numbers, colours, `rgb()`/`hsl()`; no quotes, no other functions, no
  `!important`, no negative margins), table widths dropped, and images only
  from `data:` or `blob:`: never a remote URL, a held-back placeholder or an
  image proxy link.
- **Search.**
  - The browser builds an in-memory index of subject, sender, recipients and
    preview from the decrypted metas, once per tab.
  - Body search is a separate "also search message text" option. It decrypts
    messages newest first and shows its progress.
- **Drafts.**
  1. The browser builds the MIME itself (`web/src/crypto/mime.ts`) and encrypts
     it to the user's own key.
  2. It stores the result with
     `POST /api/mail/mailboxes/{id}/sealed {blob, encMeta, size, meta}`, which
     accepts only the user's own mailboxes.

  Mail apps that hold a keyring can still open the draft.
- **Compose when the session ends** (`Compose.tsx`, `api/client.ts`
  `onSignOut`). When the session ends while a compose window has unsaved
  text (it expired, the user signed out in another tab or other sessions
  were signed out, a 401 on autosave), the window holds the switch to the
  sign-in page (`hold()`): only the text stays in this tab's memory.
  Everything else goes at once (`session.holdSignedOut`): the keyring, this
  tab's reload key K in sessionStorage, the decrypted list metadata and the
  search index (`setKeyring(null)`), and the mailbox views are unmounted
  (the address bar shows `/mail`, the sidebar no folders). A banner "Deine
  Sitzung ist abgelaufen" offers "Text kopieren" (To, Cc, Bcc, subject and
  text to the clipboard), "Neu anmelden" (the sign-in page in a new tab)
  and "Verlassen" (asked first; the text is lost). The footer says "Nicht
  gespeichert: abgemeldet". Each retry asks `GET /api/me`: once the same
  user is signed in again the hold is released without leaving the page,
  the mailbox comes back, the unlock dialog asks for the keys again, and the
  next autosave stores the draft (sealed in the browser once unlocked, or
  sealed by the server on arrival, as for any locked tab). Closing the window
  releases the hold, and the app shows the sign-in page.
  - **Another account signed in** in this browser meanwhile: the text is
    discarded (with a note) and the app goes on to the sign-in page, also
    when "Text kopieren" is pressed. Whoever uses the browser now is not
    known to be the author; offering the copy only after the old account's
    password would mean signing that account in again over the other one.
  - The text is kept **in memory only**: never in localStorage or IndexedDB,
    and not in sessionStorage either. A plaintext copy on disk would outlive
    the session and could be read by anyone with the device; sealing it
    with the tab key would only help if that key were still usable, but the
    tab key K unwraps `client_box` of the session that has just ended, and
    a reload after sign-out starts without a keyring. Memory lasts exactly
    as long as the tab that shows the text, which is what the banner
    promises. A reload or a closed tab loses unsaved text, as before.
- **Autosave** saves a draft 2.5 s after the last change. A failed save
  is retried on the browser's `online` event, when the tab comes to the
  front again, and after a growing pause (2 s, 4 s, 8 s … at most a
  minute; not while the browser says it is offline). The footer shows one
  state: "Wird gespeichert…", "Offline: noch nicht gespeichert", "Nicht
  gespeichert. Neuer Versuch läuft…" or "Gespeichert <Zeit>".
- **Another message for an open compose window** (undo send, a draft from
  the list, a reply): the open window saves its unsaved text first; if
  that fails it stays open and the new message is not opened.
- **Sending** to recipients without keys stays on the server, because the server
  has to deliver plaintext. The Sent copy is sealed. Replies and forwards build
  the quoted text and attachments in the browser.
- **Marking as spam.** Only on that explicit action, the browser sends the
  decrypted message to `POST /api/mail/messages/{id}/train`. The server
  cannot check that the text is that message, so it trains only the user's
  own Bayes model, never the global model other users fall back on (it is
  neither taught nor unlearned from such text). Training the server can
  verify (it reads the message itself, with the session's keyring for a
  sealed one) still feeds both, within the daily per-user cap, and teaches the
  global model each message once (an unverified reversal in between does not
  make a second verified training count again). The decrypted copies are held
  in RAM only, bounded per user (60 requests a minute, 200 a day) and over all
  users (64 MiB waiting for the learner); beyond that the server answers 429
  and the move still happens.
- **Unsealed messages** (accounts without a key, DMARC report mailboxes) keep
  the server-rendered path.

## Stage C: end-to-end sending (design)

- **Key discovery** happens on the server so the user's IP is not leaked.
  `GET /api/keys/lookup?email=` tries, in order:
  1. our own users (their active public key, if they publish it);
  2. WKD on the recipient's domain (advanced method, then direct);
  3. keys the user imported or pinned (`contact_keys`, public data).
- **E2EE message.**
  1. The browser builds the MIME and signs it.
  2. It encrypts it as PGP/MIME (RFC 3156) to every recipient plus the sender,
     with protected headers: the outer Subject is `...`.
  3. It sends it with `POST /api/mail/send-encrypted {envelope, message}`.
  4. The server adds Date, Message-ID and DKIM and delivers it.

  The Sent copy is that same message, sealed.
- **Incoming PGP/MIME** is sealed as usual. The browser decrypts it twice and
  checks the signature against known keys.
- **Password-protected mail to anyone.**
  1. The browser encrypts the message and attachments with a password (OpenPGP
     SKESK).
  2. The server stores the blob with an expiry of at most 28 days.
  3. The recipient gets a short plain mail with a link to
     `https://uplance.email/s/<id>`.
  4. That page decrypts in the browser and allows one encrypted reply, which is
     sealed to the sender's key and delivered to their inbox.

  Expired blobs are deleted.
- **Autocrypt.** Outgoing mail of keyed users carries an `Autocrypt:` header.
  This is a setting, on by default.

### Stage C: what is built

- **Key lookup** (internal/keylookup). `GET /api/keys/lookup?email=` for
  signed-in users answers
  `{found, usable, source, fingerprint, publicKey, expired, revoked, userIds, pinned}`.
  - Order: (0) a key the user pinned for the address (`contact_keys`
    source `pinned`) wins; (1) our own user's active key, reduced to the
    asked user ID, only when the user publishes it (`wkd.publish`, the same
    opt-out as WKD); a local domain is never asked over WKD; (2) WKD of the
    recipient's domain, advanced method (`openpgpkey.<domain>`) then direct;
    (3) the user's other `contact_keys`. The first usable key wins; an
    expired or revoked key is answered only when no source has a usable
    one. `pinned` tells that the answered fingerprint is in the user's
    contact keys. With a pinned key, (1) and (2) are still asked; when they
    offer a different key the answer carries `mismatch {source, fingerprint}`
    and compose shows a warning (the pinned key is used). When the pinned
    key is no longer usable, the other key is answered and `mismatch` names
    the pinned one.
  - Validation (go-crypto): a self-signed user ID with the address, not
    revoked, not expired (key, user ID, self-signature), an encryption
    subkey valid now. Private key material is refused.
  - WKD client: https only (port 443), every resolved address must be public
    (internal/imgproxy's ranges, checked again on the dialed address), at
    most 2 redirects (https only), 64 KiB, 6 s for both methods, no cookies,
    a neutral User-Agent. Answers are cached in RAM: 30 min found, 10 min not
    found, 2 min failed (at most 5,000 entries), per requesting user, so
    the answer time never tells one user what another looked up. Limits per user: 300 lookups and 60 WKD fetches per
    10 minutes; 16 WKD fetches in flight for the server.
  - Contact keys: `GET/POST /api/keys/contacts`, `DELETE /api/keys/contacts/{id}`;
    table `contact_keys (user_id, email, public_key, fingerprint, source, created_at)`,
    source `imported` or `pinned`, at most 500 per user, one row per address
    of the key. Settings → Encryption lists them, imports an armored key,
    removes one, and looks an address up to pin the key found.
- **Contact key pins** (web/src/crypto/pins.ts, features/mail/keylookup.ts).
  Everything above is answered by the server, so on its own it is server
  trust: a lying server could answer its own key for an address, make up
  a "pinned" row, or swap the key behind one. The browser therefore checks
  what it is given:
  - **Every key is for its address.** A lookup answer is used only when the
    key parses, carries a user ID with exactly the recipient's address that
    the key certified itself (`keyHasAddress` verifies the
    self-certification; a user ID packet appended without the private key
    does not count) and, if the server names a fingerprint, has that one.
    The fingerprint shown and compared is always the parsed key's own, so a
    missing one cannot hide the first-contact notice. Otherwise the key is
    refused (compose shows "Schlüssel abgelehnt" and treats the recipient
    as having no key). `sendEncrypted` checks the user ID again right
    before it encrypts.
  - **Pins are tagged with a key only the password gives.** The pin key is
    derived in the browser from the account password's master key
    (`deriveAccount`, HKDF label `uplance/pin/v2`), next to authKey and the
    KEK. It is never sent; it travels only inside the tab's client box
    (sealed with K, which the server never sees). When the user pins a key
    after comparing its fingerprint (`KeyConfirm.tsx`), imports one, or
    confirms an older row, the browser computes
    `HMAC-SHA256(pin key, "uplance-pin/v2\n<address>\n<primary fingerprint>\n<subkey fingerprints>\n")`
    over the key as the user saw it and stores the tag with
    `PUT /api/keys/contacts/{id}/pin {pinSig}` (column `contact_keys.pin_sig`,
    `upin2:<pin key id>:<tag>`; the server refuses anything else). Nothing
    the server holds gives the pin key: not an AK, not a private key of any
    generation (also those opened through an app password, made at a reset
    by someone else, or made on the server in stage A), not an app
    password. A pin made with the first scheme (an OpenPGP signature by an
    account key, which such a key could forge) counts as unconfirmed.
  - **States.** A row is confirmed when its tag verifies with this tab's pin
    key over the key stored now; unconfirmed when it has no tag, an old
    one, or one made with another pin key (an earlier password, or the tab
    was unlocked without the password: recovery key; then nothing can be
    confirmed either); broken when the tag was made with this pin key but
    no longer fits the stored key (subkeys stripped or swapped, another
    key, another address).
  - **A confirmed pin wins, and a broken or unusable one blocks.** When the
    server answers another key for an address with a confirmed pin, the
    browser uses the pinned key and shows the mismatch warning. When the
    pin is broken, or its key can no longer be encrypted to (expired,
    revoked, encryption subkey gone), nothing is encrypted to that address:
    compose says so and offers the key the server answers now, with its
    fingerprint, to compare and confirm. A server's `pinned` flag alone
    counts for nothing.
  - **Password changes.** The pin key follows the password: at a change,
    the pins the old pin key made are tagged again with the new one in the
    browser (both are derived there). Not when the old password was set by
    someone else (`activeByOther`: an administrator's or domain owner's
    reset, an initial password): whoever set it could have made tags with
    it, so those pins become unconfirmed. A reset with the email link (new
    password, recovery key or not) starts with a new pin key: earlier pins
    are unconfirmed until confirmed again. Accounts still on sign-in v1
    have no pin key; their pins stay unconfirmed until they switch.
  - **Trust levels.** Every usable key carries `trust`: `own` (a key of the
    user's keyring, and only for the user's own addresses), `confirmed` (a
    pin with a valid tag), or `unconfirmed` (only the server's word: first
    contact). Compose lists unconfirmed recipients with their fingerprints
    and a "Fingerabdruck prüfen" button; the reader shows a good signature
    by an unconfirmed key as "Signiert, Schlüssel noch nicht bestätigt" with
    the fingerprint, never as the green "Signatur geprüft" (`verifiedWhole`
    needs `signerTrust` own or confirmed).
  - **What stays server trust** (honestly): the first contact. Until the
    user compares a fingerprint, the key for an address is whatever the
    server (our directory, WKD fetched by the server, or a stored row)
    answers, so a lying server can still encrypt-to-itself or sign as
    anyone toward a user who never confirms; the UI says "nicht bestätigt"
    then, nothing more. The server can also hide or delete pins and their
    tags, or replace a tag with one of another pin key (the address then
    falls back to first contact, not to a forged key; only a pin it leaves
    in place with a changed key blocks), roll a pin back to one the user
    removed (it is still a pin the user once made), and see which addresses
    a user looks up and pins. Whoever learns the account password (a
    phished password, the server during a v1 sign-in or a v1 re-auth that
    the user confirmed) can derive the pin key too. Key transparency for
    our own users is not built.
- **Compose.** Every recipient is looked up while the user types.
  - All have a usable key: "Ende-zu-Ende verschlüsselt", and the message goes
    end to end.
  - Some have none: the user must choose, before sending, between "Mit
    Passwort schützen" (end to end for those with keys, a password message
    for the rest), "An alle normal senden" (today's server path for
    everyone) and "Entfernen". Nothing is downgraded without that choice.
  - None have a key: a normal send, or "Mit Passwort schützen" for all.
  - With a keyring in the tab, attachments stay in the browser and are
    uploaded only when a normal send needs them, so an end-to-end message
    never puts its files on the server.
- **Sending end to end** (web/src/crypto/pgpmime.ts, web/src/features/mail/e2ee.ts).
  - The browser builds the full MIME (mime.ts, `protectedHeaders`: the root
    Content-Type gets `protected-headers="v1"` and carries From, To, Cc,
    Subject, Date, Message-ID, In-Reply-To, References), signs it with the
    user's newest key and encrypts it to every To/Cc recipient and the
    sender, as RFC 3156 `multipart/encrypted` (armored, uncompressed). The
    outer header has From, To, Cc, `Subject: ...`, Message-ID and the
    threading ids, no Date.
  - `POST /api/mail/send-encrypted {envelope: {from, to, cc, bcc}, message, saveSent?, draftId?, replyToId?, forwardOfId?}`
    (internal/webmail/encrypted.go): the sender must be an identity the user
    may send as (the same rules as `/api/send`), the From header must be that
    address, the body must be exactly the version part and one armored
    OpenPGP message of session-key packets and one integrity-protected
    encrypted data packet (read to its end), and a Bcc header is refused. The
    server adds Date and Message-ID when missing and hands it to the queue
    (send limits, spam block, Autocrypt, DKIM as for any user mail). The Sent
    copy is that same message, sealed to the user (stage A seal around it).
  - **Undo send** (the user's `undoSendSeconds`) applies to end-to-end and
    password sends as well, but in the browser: the compose window shows
    the same "Wird gesendet … Rückgängig" and waits before anything is
    encrypted or posted. Undo keeps the window open; closing it in that time
    saves a draft instead of sending. A scheduled send is not held (the
    server keeps it until its time, as below).
  - **Bcc.** Each Bcc recipient gets a message of its own, encrypted to that
    recipient and the sender only (`saveSent: false`), so neither the headers
    nor the key ids of the main message name them. The Sent copy is the main
    message (To and Cc).
  - **From a hide-my-email alias** (`/api/send/identities` marks the
    identity `hidden`; `pgpmime.ts` `buildEncryptedSend`, `e2ee.ts`):
    - the message is **not signed**, and it is encrypted to the recipients'
      keys only, never to the user's own key: neither a signature's issuer
      nor a session key packet names the account key, which would tie the
      alias to the account and to the user's other aliases;
    - the Sent copy is a separate PGP/MIME message with the same Message-ID
      (the same inner message), encrypted to the user alone, sent as
      `sentCopy`; the server files it instead of the outgoing message and
      checks it like one (PGP/MIME only, the same From);
    - the server refuses a message from an alias whose session keys name
      one of the user's keys (400 `alias_own_key`) and one that should be
      filed in Sent without a `sentCopy` (400 `sent_copy_required`);
    - a scheduled send keeps that copy in `webmail_outbox.sent_blob_id`
      until it goes;
    - each Bcc copy is encrypted to that Bcc recipient only (no copy to the
      user); when there are only Bcc recipients, the first one carries the
      `sentCopy`.

    Compose says so ("verschlüsselt, aber nicht signiert") and warns when
    the alias identity has a display name, a Reply-To or a signature: they
    go out with every message from the alias and can link it to the
    account.
  - **One From, one Sender.** For every user message the queue takes (web,
    end to end, submission), a second From or Sender header field is
    refused (`submit.ErrSenderRefused`; internal/mailmsg counts the fields,
    internal/outbound checks them): the sender checks read every address of
    every From and Sender field, and a second field would otherwise name an
    address that some clients show and that DKIM signs with the account's
    domain.
- **Reading** (clientmsg.ts). After the stage A unseal, `multipart/encrypted`
  is decrypted with the tab's keyring and the inner (protected) headers are
  shown; `multipart/signed` (also inside the encryption) and inline PGP
  (armored messages and cleartext signatures in a text part) are verified.
  The keys that may sign for the sender's address are the lookup's key, the
  user's contact keys of that address and, for the user's own addresses, the
  tab's keys. Badges: "Verschlüsselt" (lock), "Signatur geprüft" (green, the
  signer's fingerprint in the tooltip), "Signatur nicht geprüft" (neutral:
  signed, but no key of the sender, or another key made it), "Ungültige
  Signatur" (red, with a warning: a key of the sender says it does not
  match). A message that does not decrypt (wrong key, tampered) is not
  shown. Sessions that the server unlocks (mail apps, stage A web sessions)
  still get the server's rendering, which does not open PGP/MIME.
  Display rules (pgpmime.ts; green is one rule, `verifiedWhole()`):
  - **One sender in every layer.** The outer header, the protected headers
    and a signed part must each have at most one From naming one address,
    and all that have one must agree. Otherwise the outer From is shown,
    the inner From lines are dropped, the signature is not checked (never
    green), and a red "Absender passt nicht" names what the inner part
    claims.
  - **The signer must be that sender.** Only keys with a user ID of exactly
    the shown From address count (`keyHasAddress`); a good signature by any
    other key is "Signatur nicht geprüft".
  - **Inline PGP** shows only the protected block: the text around it and an
    HTML version are dropped, and when anything else was there (text,
    HTML, attachments) the state is partial: "Nur der geschützte Teil wird
    angezeigt", never green. Inline PGP never covers the subject.
  - **Signed without protected headers.** Green means the whole body as
    shown; when the signed (or encrypted) content has no protected headers
    (no `protected-headers` on its root, and for `multipart/signed` no
    Subject of its own in the signed part), the Subject and Date shown come
    from the outer header, which the signature does not cover. The reader
    then puts "Betreff nicht signiert" next to the green badge, and the
    green tooltip says so too.
- **End-to-end rows in lists** (`sealed.ts`). Their sealed subject is
  `...`, so the browser opens them in the background as well (a few at a
  time, once per message) for the protected subject and a preview. That
  happens in the browser only; the results stay in memory (never in
  localStorage or IndexedDB) and are cleared when the mailbox locks and on
  sign-out (the keyring goes, and with it every decrypted subject, preview
  and the search index).
- **Limits while opening.**
  - Plaintext: every decryption in the browser is capped at 50 MB
    (`MAX_PLAINTEXT`, the message size limit) while it inflates: the stage A
    seal and client-sealed /s/ replies (`pgp.ts` `decryptWith`), PGP/MIME
    and inline PGP (`pgpmime.ts`), password messages on the /s/ page
    (`decryptWithPassword`) and the list worker. A
    compressed message that would grow past it (a decompression bomb) is
    refused ("tooLarge", the reader says the message is too large) and never
    held whole.
  - HTML depth: elements nested deeper than 100 (`MAX_HTML_DEPTH`) lose
    their tags, the text stays (`sanitize.ts` `flattenDeepHtml`, before
    DOMPurify).
  - HTML size: a body over 2 MB (`MAX_RICH_HTML`) is shown first as a
    simplified text view (at most 1 MB of text); the full view is one click
    away.
- **Password-protected messages** (internal/securemsg, web/src/features/secure).
  - The browser encrypts the whole message (MIME with its attachments) with
    the password: SKESK v6 with Argon2 S2K (OpenPGP.js defaults: t=3,
    64 MiB, p=4) and AEAD (SEIPD v2). Passwords need at least 10 characters
    and about 50 bits by a rough estimate.
  - So that the server can count wrong passwords without seeing one, the
    browser also derives an access key:
    `HKDF-SHA256(Argon2id(password, salt, t=3, 64 MiB, p=1), salt, "uplance/secure/access/v1")`,
    with a salt of its own, and sends its SHA-256 at creation.
  - `POST /api/secure/messages {blob, access: {salt, kdf, hash}, expiresDays (1–28), recipients, from?, fromName?, hint?}`:
    the blob must be symmetric session keys plus one encrypted data packet;
    it is kept as `<data>/securemsg/<random>.pgp`. Each recipient gets a link
    with a 128-bit id and a short plain notification from the sender's
    address (normal send limits apply): "<Sender> hat dir eine
    verschlüsselte Nachricht geschickt: https://<host>/s/<id> (abrufbar bis
    <date>)", in German and English. The hint is not in that mail.
  - `/s/<id>` (public): `GET /api/secure/s/{id}` gives sender, hint, expiry,
    the access salt and parameters and the sender's public key for the reply;
    `POST …/open {access}` answers the blob or 403 `wrong_password` with
    `attemptsLeft`. Every attempt, right or wrong, first passes a limit per
    link in RAM (10 a minute, no client addresses) and then **reserves**
    one of the link's attempts in the database, atomically, so parallel
    guesses cannot overshoot the limit; only then is the access key
    compared. A right key gives its attempt back; a wrong one keeps it.
    A limited or refused attempt is never compared, so its answer says
    nothing about the key. After the instance setting
    `securemsg.max_attempts` (default 5, 1–20) the link is burned (410 for
    the attempt that burned it, 404 after), and the message is deleted when
    all its links are. The page
    decrypts, sanitizes like the reader (no remote content, sandboxed frame,
    inert attachment types) and offers one reply: `POST …/reply {access,
    blob, encMeta, size, inReplyTo}`, encrypted in the page to the sender's
    active key; the server checks that blob and meta are encrypted to the
    sender's keys and files it in their inbox as a client-sealed message.
    Its plaintext, headers included, is whatever the replier wrote, and no
    DMARC check ever saw it, so the server marks it (keyword
    `$UplanceSecureReply`, set only by the reply route) and the reader shows
    the sender the server recorded (the link's recipient) with "Antwort über
    deinen Passwort-Link", names a different From inside as not verified,
    and drops the inner Reply-To.
  - The sender sees the links (opened, replied, locked) and can revoke early
    from the Sent copy (it carries `X-Uplance-Secure: <id>`, sealed):
    `GET/DELETE /api/secure/messages/{id}`. Expired messages and files are
    swept every 10 minutes.
  - Mixed sends file two Sent copies: the end-to-end message and the
    password one.
  - **From a hide-my-email alias** the message names only the alias: the
    sender and the notification's From are the alias address, and the
    account's display name is added only when the sender is the account's
    own address (a name set on the alias identity goes out; compose warns).
    It offers no reply: `GET /api/secure/s/{id}` gives no reply key
    (`canReply` false), and `POST …/reply` is refused (409 `no_key`), since
    the account key would tie the alias to the account.

What the server can and cannot see in stage C:

| Path | The server sees | The server never sees |
|---|---|---|
| Key lookup | the address looked up and who asked; it fetches the recipient's WKD itself (the recipient's domain sees the server, not the user) | — |
| End-to-end send | envelope (sender, every recipient including Bcc), the outer From/To/Cc and threading ids, size, time, the number of encryption keys, whether the sender is an alias, and (alias) the recipients' key ids only | subject, body, attachments, inner headers, which file names |
| End-to-end read | that a sealed message was fetched | the plaintext, the signature result |
| Inbound delivery | the SMTP envelope, as for any mail; it stores the recipient that matched (`messages.delivered_to`: the address or alias, lower case, no +tag) so a reply goes out from it and not from an address the sender wrote into To/Cc. Nothing new: it already knew the envelope, and aliases are rows of `addresses` | the plaintext |
| Password message | sender, recipients (for the notification), size, expiry, hint, when a link is opened or answered, wrong-attempt counts | the password, the content, the attachments |
| Reply on /s/ | which link replied, size, time; the replier's address is the link's recipient | the reply's content |

Kept in RAM only: WKD cache, lookup and attempt rate limits. The hint is
stored in plaintext (the sender is told not to put the password there).

## Stage D: hardening (design)

- **Image proxy.** `GET /api/proxy/image?u=<url>`, only with a link signed
  for the signed-in user and that user's session (the app page fetches it,
  never the message frame):
  - http and https only, on ports 80 and 443;
  - every resolved address is checked: no private, loopback, link-local or CGNAT
    ranges. The check repeats on each redirect, with at most 3 redirects;
  - at most 10 MB, image types only (sniffed);
  - no cookies or referrer, a neutral User-Agent;
  - a rate limit per user (4 fetches at once; 64 for the whole server, where a
    request waits up to 2 s for a slot before 503), 5 s per fetch including
    redirects and body, and `Cache-Control: private`.
- **WKD for our users.** Keys are served at
  `https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<z-base-32(sha1(local))>`,
  together with `policy` (the advanced method).
  - It needs a DNS CNAME from `openpgpkey.<domain>` to the mail host, and that
    name in the certificate.
  - Only active keys are served, and only for addresses in the key's UIDs. Users
    can opt out.
- **DANE.**
  - Certificate renewals reuse the private key, so a `3 1 1` TLSA record for
    `_25._tcp.<mx>` stays valid.
  - Outbound delivery checks the destination MX for TLSA records validated by
    DNSSEC (RFC 7672). When they exist it refuses to downgrade.
- **Published notices.** `/.well-known/security.txt`, and a transparency and
  warrant canary page in the legal module.

### Stage D: what is built, and what the owner must publish

- **Image proxy** (internal/imgproxy). `GET /api/proxy/image` needs both a
  signed link and a session whose user is the link's uid:
  `?u=<url>&uid=<user id>&e=<unix expiry>&s=<sig>`, where sig =
  base64url(HMAC-SHA256(key, "uplance-imgproxy/v1|" + uid + "|" + e + "|" + u)),
  valid at most 24 h; the key is 32 random bytes in the setting
  `imgproxy.sign_key`. Any account can sign any URL
  (`POST /api/proxy/sign {urls}`: at most 100 URLs, http/https up to 2 KB;
  others come back as ""), so a signed link alone is not enough: a request
  without a session is answered 403 `session_required`, and an unsigned URL
  or a link signed for another user 403 `bad_signature`, before anything is
  dialed (also in offline mode). A link an attacker signed for their own
  account and planted in a message, or in CSS that reaches a page, so
  never loads, neither in the message frame (opaque origin, no cookie, and
  a CSP that allows `data:` images only) nor in the app. The frame never
  gets proxy links at all: the app page fetches the images the reader
  allowed with its own session and hands the frame `data:` URLs (see
  "Remote images and trackers" in stage B; the server-rendered path
  answers `remoteUrls` and placeholders the same way, and ignores the old
  `?images=1`). The route is registered public only so that a missing
  session is 403 like a bad link. It dials exactly the address it checked
  (no DNS rebinding), sniffs the type, serves SVG only when it came as
  `image/svg+xml` and always with
  `Content-Security-Policy: default-src 'none'; sandbox`. URLs are never logged.
  A signed link works only while its uid is an active user (cached for 30 s):
  links of a suspended or deleted user stop working within 30 s. CSS
  backgrounds in mail are never rewritten to the proxy: they stay blocked.
- **WKD** (internal/wkd). Advanced method on `openpgpkey.<domain>`, routed by
  the Host header, plus the direct method on `<domain>` itself. Only the user
  ID of the asked address is served (minimal key), and only a key that is valid
  now: not revoked or expired, with an encryption subkey valid now (expired
  subkeys are left out; otherwise 404 and no Autocrypt header). Account keys
  uploaded at setup must be an Ed25519 primary key with Curve25519 ECDH
  subkeys only, at most 8 user IDs (each the sign-up address or its paired
  partner, see "User IDs for the paired address"), every packet parsed to its
  last byte, read to its end as exactly one key, and at most 16 KiB
  serialized. Settings:
  `GET/PUT /api/account/key-publishing {wkd, autocrypt}`, both on by default
  (user settings `wkd.publish`, `wkd.autocrypt`). DNS, per platform domain:

  ```
  openpgpkey.uplance.cloud.   IN CNAME mail.uplance.cloud.
  openpgpkey.uplance.email.   IN CNAME mail.uplance.cloud.
  openpgpkey.casacloner.com.  IN CNAME mail.uplance.cloud.
  ```

  With tls-mode acme the module adds `openpgpkey.<platform domain>` to the
  certificate (tlsprov.ExtraNames) once that name resolves to this server;
  it checks at start and every 6 hours. Behind a reverse proxy, the proxy needs
  those names instead. Diagnostics reports a missing CNAME per platform domain.
- **Autocrypt** (internal/outbound + internal/wkd). User mail (submission and
  webmail) gets
  `Autocrypt: addr=<from>; prefer-encrypt=mutual; keydata=<minimal key>`,
  folded to 76-character lines, before DKIM signs it. Only with an active key
  whose user IDs contain the From address, when the user did not switch it off,
  and when the client did not add its own header.
- **DANE inbound** (internal/acme, internal/dane). Renewals reuse `cert.key`
  while it has the configured key type, so the record stays valid. Publish, in
  the DNSSEC-signed zone of the MX host:

  ```
  _25._tcp.mail.uplance.cloud. 3600 IN TLSA 3 1 1 <sha256 of the SPKI>
  ```

  Print it with `GET /api/admin/dane/tlsa` (admin session; any tls-mode); the
  acme log also prints it after every issuance, and the server diagnostics
  check "dane-25" puts it into its Fix line. Key rotation ("current + next"):
  1. `POST /api/admin/dane/next-key` creates `<data>/acme/<ca>/cert.next.key`
     and returns both records;
  2. publish the "next" record next to the current one and wait at least twice
     the TTL;
  3. the next renewal switches to the next key (it becomes `cert.key`) only
     when `cert.next.key` is at least 48 h old and a DNSSEC-validated TLSA
     lookup of `_25._tcp.<hostname>` shows its 3 1 1 record; until then it
     keeps the current key and the acme log says why. To rotate at once after
     that, delete `cert.pem` and restart, which orders a new certificate;
  4. remove the old record.

  Changing `UPLANCEMAIL_ACME_KEY_TYPE` replaces the key at the next renewal;
  publish the new record first the same way.
- **DANE outbound** (internal/outbound/dane.go). With DANE on, the MX RRset
  and its DNSSEC status come from the same answer of the validating resolver
  (`UPLANCEMAIL_OUTBOUND_DNS_SERVER`, else `UPLANCEMAIL_INBOUND_DNS_SERVER`,
  else resolv.conf), and mail goes only to those hosts. An AD flag is only
  trusted from an explicitly configured resolver or a loopback one; otherwise
  every answer counts as insecure (DANE does not apply) and a warning is
  logged once. A failed MX lookup defers (4.4.3). When the MX answer is
  validated, TLSA records at `_25._tcp.<mx>` are looked up; if an MX host is a
  CNAME with a validated chain, the expanded name is tried first, then the MX
  name (RFC 7672 2.2.2). With
  records, STARTTLS is required and the certificate must match a usable record
  (DANE-EE(3): key or certificate, name and dates ignored; DANE-TA(2): chain to
  the matching anchor plus the MX name). A mismatch, missing STARTTLS or failed
  TLSA lookup defers (4.7.5); it never falls back. Without DNSSEC or TLSA,
  delivery is unchanged (opportunistic TLS, MTA-STS). Switch off with
  `UPLANCEMAIL_OUTBOUND_DANE=false`.
- **security.txt** (internal/legal). `/.well-known/security.txt` with Contact
  (`UPLANCEMAIL_SECURITY_CONTACT`, else the security contact on the admin
  transparency form, default `security@<primary platform domain>`), Expires one year ahead, `Preferred-Languages: de, en`, Canonical,
  and Policy pointing to `/transparency`.
- **Transparency page** (`/transparenz`, `/transparency`). Warrant canary and
  authority requests, edited by admins through
  `GET/PUT /api/admin/legal/transparency`
  `{reviewedAt, canary, period, received, disclosed, note}` (setting
  `legal.transparency`); `UPLANCEMAIL_LEGAL_CANARY_DATE` gives a date until an
  admin stores one. The canary counts as lapsed 100 days after `reviewedAt`.
- **Later:**
  - a .onion address on the RAM-only host (Tor, keys on the LUKS volume);
  - contacts and calendars sealed at rest (being built, see the next
    section).

### User IDs for the paired address

With paired domains (internal/paired) `name@uplance.cloud` also has
`name@uplance.email`. The key carries a user ID for both, so WKD, Autocrypt
and the key lookup work for each. Only the paired partner of the sign-up
address is added; other identities are never linked (see "Which
addresses"). Only the browser holds the private key, so the browser adds
it; the server checks and stores the public key.

- **When.** Whenever the mailbox gets unlocked in a tab
  (web/src/crypto/uidsync.ts, on every keyring change). It asks
  `GET /api/keys/user-ids` → `{hasKey, fingerprint, publicKey, userIds,
  addresses, max}`. The mail worker (mailworker.worker.ts,
  web/src/crypto/uids.ts) derives the partner address **itself**: the local
  part of the key's own primary user ID with the partner domain from a
  built-in pair list (`PAIRED_DOMAINS`: uplance.cloud ⇄ uplance.email, the
  same pairs as the server's `UPLANCEMAIL_DOMAINS_PAIRED`). `addresses` is
  only a hint whether that partner is active on the account; an address
  only the server names is never signed, and at most one user ID is added
  (a key carries at most `MAX_USER_IDS` = 2). So a compromised server (or
  the one a desktop build talks to) cannot get the key to certify an alias
  or someone else's address. If the key lacks the partner, the worker signs
  it with the unlocked key of that fingerprint and the tab sends
  `PUT /api/keys/public {fingerprint, publicKey}`. Quiet: no toast; a failure
  is logged and tried again at the next unlock. Idempotent: nothing missing,
  nothing sent. Settings → Encryption lists the addresses the key covers and
  how many are still to come.
- **How the user IDs are added.** Not with `reformatKey` (it re-signs the
  whole key): the new user ID is `<address>` (lower case, no name) with one
  fresh positive self-certification (0x13, SHA-256) by the primary key,
  dated 5 minutes back (never before the key), as setup dates the key, so a
  device clock running ahead does not make it one from the future. Key
  flags, key expiry, features and the preferred algorithms are copied from
  the primary user's self-certification, and the server requires the raw
  subpackets to be byte for byte the same, each present exactly when it is
  there and no subpacket type twice; the primary-user-ID subpacket is left
  out, so the sign-up address stays the primary user ID. Implementations
  that take key expiry, flags or preferences from the newest user ID
  self-signature (GnuPG does, and reads the first of duplicate subpackets
  where go-crypto reads the last) therefore see the same values as before. The primary key, the subkeys, their binding
  signatures and the existing user IDs stay as they are, so the fingerprint,
  the encryption subkey and everything sealed to the key stay valid.
- **Which addresses** (`addresses`, internal/accounts/keyuids.go): the
  sign-up address and its paired partner (`store.PartnerAddressOf`), the
  partner only while it is an enabled `mailbox` address of this account on a
  verified domain and not a hide-my-email alias. Nothing else: no further
  mailbox addresses, no identities (also not on the user's own verified
  domains), no aliases, no `+tag` or catch-all. Every user ID ties its
  address to the key's fingerprint, and WKD and Autocrypt publish that
  fingerprint for each address; someone who keeps a separate identity on
  their own domain would otherwise suddenly share a fingerprint with their
  main address. The paired address is the exception because the pairing
  makes the two plainly one account anyway. The alias exclusion is kept as
  defence in depth.
- **What the server checks** (`crypt.MergeUserIDs`). The upload is refused
  (422) when it is larger than 16 KiB; contains a secret key or secret subkey
  packet, a user attribute or any packet other than public key, subkey, user
  ID and signature; contains a revocation of any kind (revocation is not a
  supported flow); its primary key or its set of subkeys (by fingerprint) is
  not the stored one; a new user ID is not exactly `<address>` in lower case,
  is there twice, or its address is not one of `addresses`; a new user ID has
  no self-certification by the primary key, or one that names the primary key
  as issuer and does not verify, is expired or has a signature expiry, is
  dated in the future (more than 5 minutes) or before the key, uses a hash
  weaker than SHA-256, is not a v4 certification (0x10–0x13) or carries a
  primary-user-ID subpacket (even with the value 0); that
  self-certification has any subpacket type twice (hashed or unhashed), or
  one of the key-property subpackets (key expiry 9, preferred symmetric 11,
  hash 21 and compression 22 algorithms, key flags 27, features 30, v5 AEAD
  preferences 34, cipher suites 39) is missing where the primary user's has
  it, present where it has not, or differs from it in its raw payload
  (compared as bytes, not as go-crypto reads them: go-crypto ignores unknown
  feature bits and the v5 AEAD preferences); it carries any hashed
  subpacket other than those, creation time, issuer, issuer fingerprint and
  the OpenPGP.js salt notation (`salt@notations.openpgpjs.org`, not
  critical), or any unhashed subpacket other than issuer and issuer
  fingerprint (so no revocation key, preferred key server, policy URI or
  unknown, critical or not); any packet holds bytes its parser does not
  read (go-crypto stops reading a signature after its MPIs; bytes left
  there would be read as packets of their own by every later parser); or
  the key would have more than 8 user IDs. A stale fingerprint (a new
  generation was made meanwhile) is 409. Certifications of a new user ID by other keys (or naming
  no issuer) are **stripped**, not refused. Of several valid
  self-certifications only the newest is kept.
- **What is stored.** The server never stores the upload as it is: it keeps
  every packet it had, byte for byte, and inserts only the new user IDs, each
  with its one self-certification as go-crypto serializes the parsed
  packets (and only if that equals the uploaded bytes), before the first
  subkey. The result must read back to its end as exactly one key whose
  primary key and subkeys (by fingerprint) are the stored ones and whose
  user IDs are the stored ones plus the new ones. What the upload
  carries for the existing user IDs, the subkeys or direct signatures is
  ignored. The merge runs inside the write transaction (two uploads at once
  cannot lose each other's user IDs), the row keeps its id, generation and
  fingerprint, and the cached parsed key is dropped. WKD, Autocrypt and the
  key lookup then serve the key for each address (each still with only that
  address's user ID, `wkd.MinimalKey`): WKD answers per domain, so
  `openpgpkey.uplance.email` serves `name@uplance.email` and
  `openpgpkey.uplance.cloud` serves `name@uplance.cloud`.
- **No password.** The upload can only add user IDs that the account's own
  primary key certified, for the paired address of the account. A stolen
  session without the private key can sign nothing, so the endpoint needs
  the session (same-origin, CSRF) and is rate-limited per account (20 an
  hour), but no password. Audit: `keys.user_ids` with the number added and stripped, no
  addresses.
- **Setup.** `POST /api/keys/setup` (`crypt.ValidateAccountKey`) applies the
  same address list: every user ID of a key made in the browser is the
  sign-up address or its paired partner, packets are parsed to their last
  byte, secret key material and revocations are refused, and the key must
  read to its end as exactly one key.
- **What the server sees.** Nothing new and nothing secret: the user ID is
  an address the server knows already (it delivers its mail), and the
  self-certification is public. The private key never leaves the browser
  (the worker gets it from the tab as before). What becomes public: the
  published keys of `name@uplance.cloud` and `name@uplance.email` (WKD,
  Autocrypt, each still with only its own user ID) carry the same
  fingerprint, so anyone comparing them sees one account, which the paired
  domains make plain anyway. No other address is ever linked this way.

## Stage D: sealed contacts and calendars

Contacts and calendars get the protection mail has: sealed to the account's
key at rest, opened only in a session (a mail app's app password) or in the
browser. Built in four phases, all in the code; sealing is **off** until the
owner sets `dav.seal` to 1 (see "Phases", phase 3).

**Before.** `internal/dav` keeps each vCard or iCalendar object as text in
`dav_objects.data`, with a plaintext sort name (`full_name`) and search text
(`search`), the card's addresses in `dav_emails` (recipient autocomplete in
`internal/webmail/search.go`), and the ETag `sha256(text)[:12]`. There is no
time index: the calendar API and CalDAV `calendar-query` decode every event.
DAV logins checked the password and unlocked nothing.

### What the server stores and sees

* **A sealed collection** keeps its display name and description in
  `dav_collections.enc_props`, an OpenPGP message of the JSON
  `{"displayName":…, "description":…}`; the plaintext columns are empty.
* **A sealed object** (`dav_objects.sealed = 1`): `data` is a binary OpenPGP
  message (SEIPDv1, no compression) of the vCard or iCalendar text, encrypted
  to the owner's key. A card also has `enc_summary`, the sealed JSON the web
  app lists it by (`davcore.Summary`: the edited fields without the photo,
  and `hasPhoto`; at most 6 KiB of JSON written without HTML escaping
  (`davcore.MarshalSummary`: json.Marshal would make each `<`, `>`, `&`
  six bytes), `davcore.SealedSummaryOf` drops
  the note and then cuts long values of very large cards; sealed, at most
  8 KiB). Events have no summary. `full_name` and `search` are empty and the
  card has no `dav_emails` rows. `size` stays the plaintext size (DAV
  `getcontentlength`); `stored_size` is the ciphertext of data and summary,
  which the storage limits count (NULL for rows from before: their `size`
  is what is stored). DAV listings and syncs read neither the data nor the
  summary: only 1 KiB of a sealed object's head, to see whom it is sealed
  to, and nothing of it is kept.
  A sealed write gets a random 96-bit ETag: a hash of the plaintext would let
  anyone with the database confirm a guessed card.
* **Still visible:** per collection its URL name, kind, colour, order,
  component types and change counter; per object its id, member name (href),
  UID, component type (VCARD, VEVENT, VTODO, VJOURNAL), ETag, plaintext and
  stored size, modseq and times; the names and times of deletions
  (tombstones, 90 days). Most clients make UIDs and names random; some
  derive them from the content.
* **Never back to plaintext:** the trigger `dav_objects_seal_only` refuses
  `sealed` 1 → 0 from any path (like `messages_seal_only`), and a plaintext
  write over a sealed object is sealed first. The partial index
  `dav_objects_plain (user_id) WHERE sealed = 0` is for the sealing job.
* **Not sealed, by design:** accounts without a key (nothing to seal to;
  they keep the plaintext path), and everything in "Still visible" above.

### Sealing and opening on the server (internal/dav/seal.go)

* The instance setting `dav.seal` (`"1"` = on, off by default; set with
  `uplancemail setting set dav.seal 1|0`) seals new writes of every user
  with a key: DAV PUT, the old web API, imports; the background job of
  phase 3 seals what they stored before. The server seals with the public
  key alone (`Store.ActivePublicKey`, `SealBytes`) before the write
  transaction; inside it, `putObject` refuses
  plaintext for a user with an active key while the setting is on
  (`errMustSeal`, like `Tx.AppendMessage`), and always over a sealed object.
* **DAV logins** unlock as IMAP does: after
  `auth.Service.AuthenticateProtocol`, `keyring.Service.Protocol` opens the
  app password's slot. The keyring stays with the cached login (RAM only,
  two minutes, dropped when the auth epoch moves: password change, reset,
  revoked app password, mail apps off) and goes into the request's context
  (`crypt.WithKeyring`). An app password made before the account had a key
  opens nothing: while `dav.seal` is off it still signs in (sealed data stays
  hidden from it); once it is on, it is refused with "create a new app
  password", the IMAP text. Mail apps off refuses DAV logins as before.
* **Reads** decrypt with that keyring (`module.open`): GET, PROPFIND with
  data, multiget, sync-collection, addressbook-query and calendar-query, the
  calendar download (`writeICS`) and the old web API's reads. MOVE moves the
  ciphertext as it is. A sealed object the session cannot open (a key
  generation it has not unlocked; `crypt.Keyring.CanOpen` reads only the
  first packets) is left out of listings, syncs, queries and exports, and is
  never reported as deleted; GET and PROPFIND on it answer 423 Locked, and a
  multiget answers 423 for its href.
* Residual (as for mail, stage A): a mail app's session hands the server the
  plaintext of what it reads and writes, in RAM, for that request. An
  account with mail apps off has no DAV at all.

### davcore: the same code in the browser

* `internal/dav/davcore` holds everything that reads or writes the content:
  vCard fields, limits and photo, merging, iCalendar event editing
  (overrides, series shifts, reminders), recurrence expansion (with the
  step and time budget), VTIMEZONE generation, .ics import splitting and
  export joining. It has no store, HTTP or crypto dependencies;
  `internal/dav` calls it for plaintext objects.
* `cmd/davcore-wasm` builds it for the browser (`GOOS=js GOARCH=wasm`,
  `-trimpath -ldflags="-s -w"`): 5.7 MiB, 1.6 MiB gzipped. It sets
  `globalThis.davcore` with `call(name, json)` and one function per name,
  each JSON in and JSON out (`{"ok":true,"result":…}` or
  `{"ok":false,"error":{code, message, fields?}}`): `parseVCard`,
  `buildVCard`, `mergeVCards`, `splitVCards`, `joinVCards`, `validateICal`,
  `expandEvents`, `createEvent`, `updateEvent`, `deleteInstance`,
  `splitICS`, `joinICS`, `version` (documented in `davcore/jsonapi.go`).
  Inputs and answers use the JSON of the old API, so the pages keep their
  types.
* `web/scripts/build-wasm.mjs` runs before `vite build`: it builds the module
  (or takes `DAVCORE_WASM` from the Dockerfile's `wasm` stage) and puts it
  with the same Go's `wasm_exec.js` into `/assets/` under content-hashed
  names (cached forever); `web/src/wasm/davcore.gen.ts` names them.
  `web/scripts/dav-check.mjs` (`npm run check:dav`) loads the module in Node
  and compares every answer with the Go golden files
  (`davcore/testdata/golden`, rewritten with
  `go test ./internal/dav/davcore -run TestGolden -update`).

### The sealed web API (internal/dav/sealed_api.go)

For accounts with a key (else 404 `no_key`). The browser encrypts and
decrypts; the server checks what it can.

* `GET /api/dav/collections?kind=` lists collections with `encProps`
  (base64; null for a plaintext collection, which shows its name instead).
  `POST /api/dav/collections {kind, encProps, color?, order?, components?}`
  and `PATCH /api/dav/collections/{id} {encProps?, color?, order?}`.
* `GET /api/dav/objects?collectionId=&since=<modseq>&data=0|1&limit=` pages
  through the members changed since `since` (sealed and plaintext rows; with
  `data=1` the stored bytes, at most 8 MiB a page) with the names deleted
  since; `next` asks for the following page, `syncSeq` is the next `since`.
  A `since` older than the pruned tombstones answers 410 `sync_expired`.
  `GET /api/dav/objects/{id}/data` is one object's stored bytes.
* `PUT /api/dav/objects {collectionId, id?, uid, component, data, summary,
  size, ifMatch?}` stores one sealed object: `data` and `summary` (required
  for cards, at most 8 KiB, refused for calendar objects) are OpenPGP
  messages, armored or base64; `size` is the plaintext length. Replacing (by `id`, or a UID the collection holds) needs
  `ifMatch` (the ETag, or `*`); a new object with a UID the collection holds
  is 409 `uid_conflict`, a stale ETag 409 `changed`.
  `POST /api/dav/objects/batch {collectionId, items, deletes}` does up to 200
  of each for imports and merges (each on its own; a full storage stops the
  rest). `DELETE /api/dav/objects/{id}?ifMatch=`,
  `POST /api/dav/objects/{id}/move {collectionId, ifMatch?}`.
* **Checks:** every blob must be an OpenPGP message whose session keys are
  encrypted **only** to the user's own keys, followed by one
  integrity-protected data packet and nothing else
  (`store.Store.CheckSealedTo`; 400 `not_sealed`); the plaintext size and the
  ciphertext (at most the object limit plus 16 KiB) are bounded; the storage
  limits count the ciphertext, summaries included; the component must fit
  the collection. The server cannot check that the plaintext is a valid
  vCard or iCalendar object: the browser runs the same checks (`davcore`)
  before it seals.
* The old `/api/contacts/*` and `/api/calendar/*` stay for accounts without
  a key. The web app takes the sealed path when `GET /api/dav/collections`
  answers `"sealed": true` (`dav.seal` is on, or the account already has a
  sealed object or collection name).

### Phases

* **Phase 0 (done):** davcore, the WebAssembly build, the golden check.
* **Phase 1 (done):** migration `dav/0002_sealed.sql`, sealing and opening on
  the server, DAV unlock, the sealed web API; tests in
  `internal/dav/sealed_test.go`. Sealing is off.
* **Phase 2 (done, web app):** the Contacts and Calendar pages load davcore in a
  Web Worker and use the sealed API: decrypt summaries once per tab and
  search them locally; the recipient autocomplete merges the server's
  `dav_emails` (plaintext contacts) with the decrypted ones; birthdays,
  duplicates and merge, import (split, seal, batch) and export (join) run in
  the browser; the calendar view expands the decrypted events of the range.
  Files: `web/src/crypto/davworker*.ts`, `davsync.ts`, `davapi.ts`,
  `features/contacts/sealedStore.ts`, `features/calendar/sealedEvents.ts`;
  checks in `web/scripts/dav-client-check.mjs`. Limits: a large card's
  sealed summary is shortened (`davcore.SealedSummaryOf`), so groups,
  duplicates and search can miss a cut value (the editor reads the whole
  card); the calendar decrypts every event on first load.
* **Phase 3 (switch on; code done, off until the owner switches):**
  `uplancemail setting set dav.seal 1` on the server (no restart: the
  setting is read per use; audited as `setting.set`). The command prints
  what is left to seal, the projected storage growth (`dav.ProjectSealing`:
  per object the plaintext plus the OpenPGP overhead of a message to the
  user's key, for a card its summary; how many users end up over the limit
  and over 1.5 times it) and how many app passwords stop working for DAV.
  `GET /api/legal` answers `davSealed` (the setting is "1"); the privacy
  policy and the whitepaper call contacts and calendars sealed only then.
  `dav.seal 0` switches back: new entries are stored readable again and the
  job stops; what is sealed stays sealed, and those accounts keep the
  sealed path of the web app.
  * **The job** (`internal/dav/sealjob.go`, public key only, started with
    the dav module; first round a minute after start, then every minute
    while idle, every 250 ms while work is left). For every user with an
    active key and plaintext left: the collections' display names and
    descriptions go into `enc_props` (the columns are emptied, the CTag
    moves); then one batch of at most 50 objects (and about 4 MiB of
    plaintext) is read, sealed outside the writer lock (data; for a card the
    summary of `davcore.SealedSummaryOf`, or a name-only summary for a card
    that no longer parses; none for calendar objects) and swapped in one
    short `Store.Write`: random ETag, a new modseq per object (sync token
    and CTag move, so clients fetch each object once more and get the same
    text), `stored_size`, `full_name` and `search` emptied, the card's
    `dav_emails` rows deleted. A row whose modseq or collection changed
    since it was read (a write, a move, a delete), or a key replaced in the
    meantime, is left for the next round. The data is the job's only state,
    so a restart resumes where it stopped. When the user's last plaintext
    object is sealed, any address row left goes too.
  * **Storage limits:** sealed objects are larger (OpenPGP packets, and a
    card's summary of up to 8 KiB). The job seals regardless of
    `UPLANCEMAIL_DAV_MAX_USER_BYTES` (privacy first: refusing would leave
    plaintext) and logs a user who ends up over it (by id). Over 1.5 times
    the limit, every admin also gets the alert `dav.over_limit`
    (internal/notify; sizes only). That user can read, delete and edit;
    only writes that need more room answer 507 until there is room.
  * **Removing the plaintext from the files:** every store connection has
    `secure_delete` on, so the sealing UPDATEs and DELETEs zero what they
    free; but the replaced pages stay in the WAL until a checkpoint, and
    unused space inside a page can still hold pieces of old rows (a test
    with the cards of a user without a key in the same pages finds them).
    So: when a round finds nothing left it can seal and something was
    sealed since the last run, `Store.Checkpoint` runs `PRAGMA
    wal_checkpoint(TRUNCATE)` (writer lock only for the checkpoint); once
    the backlog is done (nothing plaintext left of any user with a key,
    objects that failed aside) and something was sealed since the last
    VACUUM, one `Store.Compact` rebuilds the database as for mail (temporary
    files on the data volume, free-space check; it holds the writer lock
    for the rebuild, writes wait). Until that VACUUM, pieces of the
    plaintext can remain in the database file. Failures (a busy checkpoint,
    no room, anything) are retried after 1 minute (checkpoint) or 5 minutes
    (VACUUM), twice as long after each failure in a row, at most 1 or 6
    hours. Flags and times in the settings table
    (`dav.sealjob.checkpoint_*`, `dav.sealjob.compact_*`). Tests:
    `sealjob_more_test.go` (the remnants are there after the checkpoint and
    gone from the database file and the WAL after the VACUUM).
  * **Logs:** counts and ids only (a progress line a minute, the totals of
    a pass, a user who is done or over the limit, an object that failed);
    never names, addresses or content.
  * **What users notice:** CardDAV/CalDAV apps download every entry once
    more (new ETags); a local edit made against an old ETag gets 412 once
    and is retried by the app. App passwords made before the account had a
    key are refused for DAV with "Create a new app password" (IMAP already
    refused them); a cached login of such a password is refused at once,
    not after the cache's two minutes. The storage shown in "Connect your
    apps" grows. The web app reads everything through the sealed API:
    first loads decrypt in the browser; the server's recipient
    autocomplete (`dav_emails`) and the old API's search, groups and
    duplicates no longer see sealed cards, the web app does all of that
    from the decrypted summaries (phase 2). Server-side REPORT filters
    (addressbook-query, calendar-query) and the downloads decrypt with the
    session's key and work as before. Accounts without a key: no change.
  * **Still plaintext after phase 3:** per object its id, href, UID,
    component type, ETag, plaintext and stored size, modseq and times; per
    collection its URL name, kind, colour, order, component types, change
    counter and times; per user the number of objects and collections and
    the bytes used; deletions (names and times, 90 days). Tests:
    `internal/dav/sealjob_test.go`, `cmd/uplancemail/setting_test.go`.

### Open risks

* **Decrypting in each tab** costs about 1 ms per object (one public-key
  operation each): 5,000 contacts take seconds on first load. Summaries are
  small and decrypted in a Worker; events of a range must all be decrypted
  (no time index on the server for sealed events).
* **Module size:** 5.7 MiB (1.6 MiB gzipped), loaded only by the Contacts
  and Calendar pages and cached forever under its hash. Most of it is the Go
  runtime, `fmt`/`encoding/json` and the embedded time zone database.
* Server-side features that read contacts lose sealed ones: the webmail
  autocomplete (`dav_emails`) and the old API's search, groups, duplicates
  and import matching by address. The web app does these in the browser
  (phase 2); a client that still uses the old API sees sealed cards only by
  opening them.
* **The VACUUM blocks writes:** it holds the writer lock for the rebuild
  (seconds to minutes on a large database); deliveries and DAV writes
  wait, they do not fail. It runs once per completed backlog, not per
  pass. If the owner switches sealing off before the backlog is done, it
  does not run, and pieces of what was sealed can stay in the file until
  it is switched on again and finished.
* **Over the limit after sealing:** a user near
  `UPLANCEMAIL_DAV_MAX_USER_BYTES` can end up over it (small cards grow
  most: the OpenPGP overhead and the summary come on top of each); new
  entries fail until something is deleted. The switch-on command shows the
  projection; the log names the user id, and admins get an alert over 1.5
  times the limit.
* **Switching off** stores new entries readable again while sealed ones
  stay sealed: a mixed state the web app handles (it lists both). The
  privacy texts follow `davSealed` and describe contacts and calendars as
  not sealed again.
