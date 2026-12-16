# Team roles

Uplance Mail separates the people who run the service from its customers.
Every team member has exactly one role; customers have none
(`users.staff_role`, `internal/store/staff.go`).

| Role | Who | May |
|---|---|---|
| **Owner** | the person responsible for the service; exactly one | everything, and the only one who gives or takes the admin role and hands ownership over |
| **Admin** | technical operators | everything else: platform domains, plans, settings, backups, diagnostics, news and status, legal pages, Discord, the audit log, accounts below admin |
| **Moderator** | abuse and spam | held outgoing mail (approve, reject), sending suspensions and bounce flags, the outbound queue and its numbers, the delivery log, forward reviews, inbound filter stats, suspending and unsuspending customer accounts |
| **Support** | customer support | the support desk (tickets, canned responses, help articles), looking accounts up, resetting a locked-out customer's password or two-factor sign-in |

Admin and owner are what the code calls administrators (`users.is_admin`,
kept equal to the role by the store), so every older administrator check
means "admin or owner".

## Permissions

Routes ask for a permission, not a role (`httpapi.Server.Staff(perm, …)`;
`Admin(…)` is `Staff(PermAdmin, …)`):

| Permission | Roles |
|---|---|
| `users` (look accounts up, read only) | support, moderator, admin, owner |
| `support` | support, admin, owner |
| `moderate` | moderator, admin, owner |
| `admin` | admin, owner |
| `owner` | owner |

`TestStaffRoutePerms` (`internal/e2e/staff_roles_test.go`) pins the
permission of every non-admin staff route, so a route cannot drift into a
weaker permission unnoticed. `GET /api/me` returns the user's `staffRole`
and the `permissions` they have right now; the web app builds its menu and
route guards from them.

## Ranks

Acting on someone else's account (suspend, delete, reset password or
two-factor sign-in, change the role or the account's limits) needs a
higher rank: owner (3) > admin (2) > support = moderator (1) > customer (0).
So support and moderators only act on customers, admins on support,
moderators and customers, the owner on everyone. Nobody changes their own
account through staff tools, except that administrators may still edit their
own name, storage and plan. The sending pool, the pool limits and the
trusted-sender flag (docs/BULK.md) are administrators' for customer accounts
and follow the rank rule without that exception; on any team member's
account (their own included) and for tier pools they are the owner's alone
(403 `owner_only`). Switching a pool's active address (`/admin/pools`) and
taking an address off a customer's suppression list are administrators'.
Creating an account is administrators' (an administrator account only the
owner's); it gets a setup link for the person it is for by default, or an
initial password they must change, never a password the server keeps as a
hash (docs/E2EE.md, "Account creation"). A new setup link for an account
still without a password follows the rank rule. The same rule holds for the domain mailbox API:
a domain owner or domain admin cannot reset the password of a staff member
whose mailbox is on their domain, and an admin cannot retarget an alias that
delivers to an admin or the owner (`httpapi.Server.ActOn`).

The rule covers mail too. Held outgoing mail, the outbound queue, the spam
log and forward reviews show a viewer only mail of accounts they may act on,
plus system mail (`httpapi.ActOnScope`); anything else answers 404, like a
row that does not exist, so probing ids tells nothing. The owner sees all.
Mail sent from a hide-my-email alias is the exception: refusing it by its
owner's rank would reveal whose alias it is, so every moderator sees and
decides it, except its own user.

Billing (docs/BILLING.md) follows the same rule: the billing panel on the
user page (plan, subscription, Stripe customer, payment risks) shows one's
own account and accounts below one's rank; handing an account's tier to its
subscription or taking it away is the administrators', and the Stripe
overview on the tiers page too.

Bookkeeping (docs/BOOKS.md, `/admin/books`) is the **owner's alone**
(`store.PermOwner`): the turnover of the whole Stripe account, the journal
and the Kleinunternehmer status are the operator's business, not the
team's. Admins, moderators and support get 403 on every
`/api/admin/books*` route, and no admin alert carries its figures or
thresholds; the owner is told by mail in their own mailbox.

Support does not reset the password or two-factor sign-in of a customer who
owns, administers or claims a domain (403 `domain_owner`): whoever gets in
holds those domains too, so that is for an admin. Looking accounts up
(`users`) shows the activity log and two-factor details only of accounts the
viewer may act on (and their own), and the recent audit entries on a user
page only to admins.

## Changing roles

- **Web:** an admin gives and takes support and moderator on the user page;
  the owner also admin, and hands ownership over there (the new owner must
  have two-factor sign-in on; the previous owner becomes admin). The Team
  page (`/admin/team`) lists everyone with a role and whether their
  two-factor sign-in is on. API: `PUT /api/admin/users/{id}/role`,
  `GET /api/admin/team`.
- **Server (root):** `uplancemail user role <email> owner|admin|moderator|support|none`.
  This names the first owner after an upgrade (the upgrade makes every
  former administrator an admin and nobody owner), and it is the way back in
  if nobody can sign in as owner any more.
- A suspended account gets no role. Every change is in the audit log
  (`admin.user.role`, from and to) and is published to the person
  (`staff.role_changed`): their app reloads its menu at once, their Discord
  roles follow, and if they lost the support desk their tickets are
  unassigned.

## Signed commitments

Every team member signs the commitment to the secrecy of telecommunications
(§ 3 TDDDG, § 206 StGB) before getting a role, and the owner countersigns.
That happens in the app, as a simple electronic signature with evidence (no
qualified signature, no outside provider). Code: `internal/store/esign.go`
(core migration 0016), `internal/accounts/esign.go`; web:
`web/src/features/settings/documents`, `web/src/features/admin/documents`.

1. **Document (owner).** Admin, Documents (`/admin/documents`): title, text in
   Markdown (typed, pasted or loaded from a `.md` file; up to 200 KB) and
   whether it is *required before a team role*. Each saved version is kept
   unchanged with the SHA-256 of its exact text; editing saves the next
   version under the same key and retires the one before; in the same
   transaction the open requests for older versions are withdrawn (reason
   `new_version`): the owner's "Offene Anfragen" no longer lists them, the
   signer sees "zurückgezogen, neue Version" and cannot sign them, and the
   save says how many were withdrawn. The database refuses changing or
   deleting a version (triggers).
   From the server: `uplancemail document add -title T -file F.md [-required]
   [-slug S]` saves a document (or with `-slug` its next version) under the
   owner, audited the same way; `uplancemail document list` lists them.
2. **Request (owner).** Admin, Signatures (`/admin/signatures`): pick the
   document's current version, find the account (the users search) and ask.
   The account gets a mail (its language, German or English) with the link
   and sees it under Settings, Documents (`/settings/documents`). An open
   request can be withdrawn. An account is not asked twice for a version:
   409 `already_requested` while a request is open, `already_signed` once it
   signed (or it was countersigned).
3. **Signing (the account).** The page shows the text (Markdown rendered as
   React elements, no HTML), its version and SHA-256. Signing takes the tick
   "Ich habe das Dokument gelesen und verstanden" (or its English wording;
   the server gives the exact text, `store.SignStatements`, and the browser
   sends the language it showed), the typed full name and
   the account password, checked exactly like making an app password (the
   auth key on sign-in v2). The server refuses (409) a request that is no
   longer open (`not_pending`), a version that was replaced or a hash other
   than the stored one (`document_changed`: the browser sends the hash of
   the text it showed).
4. **Countersignature (owner).** Typed name and password again.
5. **Proof.** `/settings/documents/{id}/proof` (signer) and
   `/admin/signatures/{id}` (owner): a printable page (print to PDF) with the
   title, version, full text and its SHA-256, the signer's typed name and
   address at signing, the time in UTC and Europe/Berlin, the method
   (password or sign-in v2 key), the account ID, the confirmation ticked, the
   countersignature, and the evidence: the canonical JSON (sorted keys, no
   HTML escaping) stored at signing and its SHA-256. The signature's JSON
   holds the request id; the document's slug, version, title and SHA-256;
   the signer's typed name, address, method and account ID (the user ID,
   not the account number, which is a sign-in credential); the confirmation
   ticked, word for word, with its language (`de`/`en`); and the time. The
   countersignature's JSON holds the request id, the countersigner's name,
   address and method, the time and the signature's evidence hash. The page
   checks the hashes again and reads both JSONs, comparing each field with
   the value it shows (and the confirmation with the known wordings, and the
   countersignature's signature hash with the signature's evidence hash); a
   field that does not match is marked on its row and named in an error
   above the facts. This is a consistency check, not a server signature: no
   signing keys are kept. The signatures page also has the proof list (name,
   role, signed, countersigned), the "Nachweisliste"; on phones it shows as
   cards.
6. **Role gate.** While a document is flagged required, giving an account a
   team role (or another one of no lower rank, e.g. support to moderator)
   answers 409 `signature_required`, naming the documents, unless the
   account has a countersigned signature of the *current* version of each.
   The 409 carries the titles (`fields.documents`) and the app names them.
   The user page knows the person's missing documents and says so before
   any confirm dialog. Account creation is gated too: while documents are
   required, `POST /api/admin/users` with `isAdmin` answers 409
   `signature_required` (a new account has signed nothing; the tickbox is
   replaced by a hint): create the account, have it sign, then give the role.
   Taking a role, stepping down and the owner handover are not held up, and
   people who already have a role keep it: the Team page shows each
   member's status ("Unterschrift fehlt"). A new version makes everyone sign
   again before their next new role. The server CLI (`uplancemail user role`)
   is not gated: it is root's way back in.

**Stored** (`esign_documents`, `esign_requests`): the versions (title, text,
hash, required, created, retired, by whom); per request the account and its
address when asked, who asked and when, the state and when it was withdrawn;
per signature the typed name, the account address at signing, the time, the
method and the evidence JSON with its hash; the same for the
countersignature. When and how, never where from: no IP address, no user
agent. A signature survives the deletion of the signer's account (the
account link becomes empty, name and address stay), is never deleted through
the app, and the database refuses deleting, replacing or changing it: on a
signed row a trigger allows only the account references going to NULL
(an account deleted; every other column unchanged) and, once, signed →
countersigned with the countersignature columns filled (everything else
unchanged); another trigger refuses an insert with an id already used
(`INSERT OR REPLACE`). Requests that were never signed (open or withdrawn)
are deleted with the account. Every step is in
the audit log (`esign.document.create`, `esign.request`, `esign.withdraw`,
`esign.sign`, `esign.countersign`).

## Held mail and the secrecy of telecommunications

E-mail here is a number-independent interpersonal communications service, so
the secrecy of telecommunications applies to content and traffic data
(§ 3 TDDDG, § 206 StGB): the team may access them only as far as running and
protecting the service needs. § 12 Abs. 4 TDDDG allows processing traffic
data (not content) to detect and stop unsolicited mail. Held outgoing mail is
therefore reviewed like this (`internal/outbound/heldconsent.go`):

1. **Automated scan.** The outbound spam scan scores every user submission
   and holds suspicious mail (`/admin/outbound-spam`). Its reasons are
   categories (bulk, phishing wording, block-listed link domain, dangerous
   attachment, …), recorded with the score.
2. **Default view: traffic data only.** Moderators see the sender account and
   envelope sender, the number of recipients and their domains (no local
   parts), the size, the time, and the score with its reasons. No subject,
   no text, no attachment names, no recipient addresses — also not in the
   queue view (a held entry's subject is blank there and its recipients show
   as `…@domain`) and not in the delivery log (its queued row lists
   `…@domain` and is not found by address until the message is released).
   A block-list reason names the list, not the linked domain; the full
   reasons come with the content. The spam entry no longer stores the
   subject at all.
3. **The sender decides.** When mail is held, the sender is told in the app
   (`/notices`, a banner) and by a system message in their mailbox, German or
   English by their language setting, and can, within the consent window
   (`consentHours`, default 72 h, Admin → Outgoing spam → Settings):
   - **"Prüfung erlauben" / "Allow review":** moderators may open the
     content of this one message (`GET …/held/{id}/content`): the From,
     Sender, Reply-To, To, Cc, Subject and Date fields, the first 1,000
     characters of the text, the attachment names and the recipients;
   - **"Zurückziehen" / "Withdraw":** the message is deleted unsent and a
     copy goes into the sender's drafts (sealed for an account with a key).
4. **Deciding.** A moderator may approve at any time. Rejecting waits until
   the sender allowed the review or the window has passed (409
   `awaiting_sender`); without consent the decision rests on the traffic
   data and the automated result alone. Forwards are never asked (their
   content is a third party's) and are decided on traffic data.
5. **Every content access is logged** before anything is shown:
   `outbound.held_content_view` (who, when, which queue message) in the
   audit log; consent and withdrawal are logged too (`outbound.held_consent`,
   `outbound.held_withdraw`, without the account for alias mail).
6. **Statement of reasons.** A rejected message's sender gets a statement of
   reasons (DSA Art. 17) in the app and the mailbox, with the moderator's
   optional note (no content), the automated part, the clause of the terms
   and how to appeal (see below).

**Operator duty:** the detection procedure (automated scan of outgoing mail
using traffic data, held mail, the review only with consent) has to be
reported to the Federal Commissioner for Data Protection and Freedom of
Information (BfDI) per § 12 Abs. 4 TDDDG, and the privacy policy describes it.

## Statements of reasons (DSA Art. 17)

Every restriction of an account or of a user's mail sends the account a
notice (`internal/notices`): in the app under `/notices` (banner on every
page) and as a system message into the mailbox, in the account's language,
with Reply-To the support address so a reply is an appeal ticket. The text
states the decision with its scope and duration, the facts, whether
automated means detected it and whether they decided, the clause of the terms
(`internal/legal/terms` Section* ids, anchors of the terms page) and the
redress: a reply or "Einspruch einlegen" on `/notices` (a support request
naming the notice number `M-<id>`); out-of-court dispute settlement is not
offered, courts remain open.

| Decision | Kind | Sent by | Automated |
|---|---|---|---|
| sending suspended after repeated blocks | `sending_suspended` | the outbound scan | detection and decision |
| hide-my-email alias blocked for sending | `alias_blocked` (mailed to the alias) | the outbound scan | detection and decision |
| held message rejected | `held_rejected` | a moderator | detection only |
| account suspended | `account_suspended` (also to the confirmed recovery address) | a moderator, with a reason (required: the API answers 422 without one) | as the moderator states |
| takedown after a report (an address, alias, domain or page taken down or restricted) | `takedown` (an alias is told through the alias) | a moderator: "Tell the affected account" on a support ticket or the user page (`POST /api/admin/notices/takedown`, moderate) with what was done, the assessment, the reported category and the duration; the notifier is never named | as the moderator states |
| outside forward removed in the forward review | `forward_removed` (to the address's account, else the domain's owner) | a moderator | no |

Information with steps to fix it, nothing to appeal (no "Appeal" button;
`appealable: false` in `GET /api/notices`): `domain_blocklisted` (an own
domain on a domain blocklist, internal/diagnostics), `bounce_flagged` (the
bounce threshold, together with the moderators' alert), `restored` (account
or sending suspension lifted), `dkim_rotation_due` (an own domain's DKIM key
reached the rotation age, every 30 days per key), `domain_released` (an
unverified domain or claim lost to another account) and
`contacts_over_limit` (contacts and calendars over their storage limit after
sealing).

The short SMTP and HTTP error texts of a suspended account or alias point to
the notice in the mailbox. Notices are kept 400 days.

## Two-factor sign-in

With "Require two-factor authentication for staff" on (Settings → Security; the
setting `auth.require_2fa_admins`, on by default), a team member without two-factor sign-in
reaches no staff route (403 `admin_2fa_required`), gets no moderation
notifications, no Discord team role, and is an ordinary user everywhere else
until they turn it on (`auth.StaffAccessSQL` keeps the SQL checks in step
with `auth.Service.AdminAccess`). The app shows them only where to turn it
on.

Support resets a customer's password or two-factor sign-in, not both: once
the team reset one of them, the other needs an administrator for 7 days
(403 `reset_needs_admin`, docs/TWO_FACTOR.md).

## Discord

With Discord linking set up (`/admin/discord`), linked team members get the
matching role on the community server: owner and admin the Team role,
moderators Moderator, support Support (role ids under "Teamrollen"). Roles
follow role changes within a minute, also changes made with the CLI and
two-factor sign-in turned on or off, and are removed when the account is
unlinked or suspended or the role is taken away (`internal/discord`).

## Upgrading to roles (v1.5.0)

The migration copies `is_admin` into `staff_role = 'admin'` and support desk
members (`support_staff`) into `support`. Then, on the server:

```sh
uplancemail user role <owner's email> owner
```
