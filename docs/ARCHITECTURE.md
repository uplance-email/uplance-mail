# Uplance Mail — architecture and contracts

Self-hosted, multi-tenant mail server + webmail in one Go binary (`uplancemail`, module `uplancemail`)
with an embedded React SPA. SQLite (WAL) for metadata, content-addressed files for message bytes.
This file is the contract for feature work: **stay inside the package/folder you own, plug in through
the seams below, never edit core files, `go.mod`/`go.sum`, `web/package.json` or another owner's folder.**
If a seam is missing something, ask the core owner instead of working around it.

## 1. Package map and ownership

Core (locked; read, use, do not edit):

| Package | What it is |
|---|---|
| `cmd/uplancemail` | binary: `serve`, `domain add/list`, `user add/list/passwd`, `alias add`, `version` |
| `internal/app` | lifecycle, module registry (`app.Register`), `App` = all seams, `Listen`/`Go`/`Addr` |
| `internal/config` | flags + `UPLANCEMAIL_*` env; dev/prod defaults; `Getenv`, `Offline()`, `ForTest` |
| `internal/store` (+`blob`) | the only owner of persistent state: schema, migrations, typed API, blob files |
| `internal/events` | in-process bus: per-user change notifications |
| `internal/auth` | password hashing (+legacy upgrade), sessions, app passwords, protocol login, rate limits |
| `internal/httpapi` | router, auth levels, CSRF, JSON errors, pagination, SSE, SPA serving, security headers |
| `internal/smtpin` | inbound SMTP (MX) server + the ordered check pipeline |
| `internal/delivery` | address resolution, atomic delivery into mailboxes, rules-stage seam |
| `internal/submit` | the outbound contract: `Submitter`, `Submission`, errors, `Switch` |
| `internal/mailmsg` | MIME parsing: `ParseMeta`, `ParseBody`, `ReadPart`, `HTMLToText` |
| `internal/tlsprov`, `dkimkeys`, `webui`, `deps`, `features`, `apptest` | TLS provider registry; DKIM key helpers; embedded SPA; pinned deps; module linking; test harness |
| `web/src/{api,app,components,lib,styles,pages}`, `web/src/App.tsx` | fetch client, session, SSE hook, shell, UI kit, route table |

Feature packages (stubs exist, each registers a module; the doc comment in `module.go` is the brief):

| Owner | Go package(s) | Web folder | HTTP prefixes | Table / env / settings prefix |
|---|---|---|---|---|
| inbound | `internal/inbound` (SPF, DKIM, DMARC, DNSBL, greylist, spam, virus), `internal/rules` (filters, forwarding, vacation) | — | `/api/admin/inbound/*` | `inbound_`, `rules_` |
| outbound | `internal/outbound` (queue, MX delivery, DKIM signing, DSN, submission 587/465, sending pools, see 5e), `internal/acme` | — | `/api/outbound/*`, `/api/admin/outbound/*`, `/u/*` (one-click unsubscribe) | `outbound_` (acme: files in `<data>/acme`) |
| imap | `internal/imap` (go-imap/v2 server, 143/993) | — | — | `imap_` |
| mail | `internal/webmail` | `web/src/features/mail` (`/mail/*`) | `/api/mailboxes*`, `/api/messages*`, `/api/threads*`, `/api/search*`, `/api/drafts*`, `/api/send*`, `/api/attachments*` | `webmail_` |
| accounts | `internal/accounts` | `features/auth` (`/login`, `/signup`, `/forgot`, `/reset`, `/setup`), `features/settings` (`/settings/*`) | `/api/auth/signup*`, `/api/auth/password*`, `/api/auth/recover*`, `/api/auth/setup*`, `/api/account/*`, `/api/settings/*`; the whole host `UPLANCEMAIL_CAPTCHA_HOST` (`captcha.go`: Turnstile on an origin of its own, framed by `/signup`) | `accounts_` |
| domains | `internal/domains` | `features/domains` (`/domains/*`) | `/api/domains*` | `domains_` |
| admin | `internal/admin` | `features/admin` (`/admin/*`) | `/api/admin/*` (except the two module subtrees above) | `admin_` |
| support | `internal/support` (tickets from mail via `delivery.Intake`, FAQ, DSA Art. 16 notices: `report.go`) | `features/help` (`/help`), `features/admin/support` (`/admin/support/*`), `features/report` (`/melden`, `/report`) | `/api/support/*`, `/api/admin/support/*` | `support_`, env `UPLANCEMAIL_SUPPORT_*`, setting `support.addresses` |
| aliases | `internal/aliases` (hide-my-email aliases) | `features/settings` (`/settings/aliases`) | `/api/aliases*` | `aliases_`, settings `aliases.*` (see 5b) |
| news | `internal/news` (news posts to Telegram/Discord/homepage, status page and checks, Telegram bot, release notes) | `features/admin/news` (`/admin/news`, `/admin/news/status`), `features/home` (news section, `/status`) | `/api/admin/news*`, `/api/admin/status*`, `/api/public/news`, `/api/public/status`, `/api/telegram/webhook`, `/news.atom` | `news_`, env `UPLANCEMAIL_NEWS_*`, `UPLANCEMAIL_TELEGRAM_*`, settings `news.*`, `status.*` (see 5c) |
| discord | `internal/discord` (Discord account linking, guild roles) | `features/settings` (`DiscordSection`), `features/admin/discord` (`/admin/discord`) | `/api/account/discord*`, `/api/discord/callback`, `/api/admin/discord*` | `discord_`, env `UPLANCEMAIL_DISCORD_*`, settings `discord.*` (see 5d) |
| notices | `internal/notices` (notices to account holders: statements of reasons, DSA Art. 17, and held-mail choices; mailbox copies by a worker) | `features/notices` (`/notices`, `NoticesBanner` in AppPage) | `/api/notices*` | `notices_`, env `UPLANCEMAIL_NOTICES_INTERVAL` (see 5g) |
| billing | `internal/billing` (paid plans through Stripe: embedded Checkout on the payment origin, management via the API, webhook → tiers) | `features/pricing` (`/preise`, `/pricing`), `features/settings` (`/settings/plan`), admin user page, `/admin/tiers`; `internal/billing/payweb` (the payment origin's pages) | `/api/billing*`, `/api/stripe/webhook`, `/api/admin/billing`, `/api/admin/users/{id}/billing`; the whole host `UPLANCEMAIL_PAY_HOST` | `billing_`, env `UPLANCEMAIL_STRIPE_*`, `UPLANCEMAIL_BILLING_*`, `UPLANCEMAIL_PAY_HOST` (see 5f, docs/BILLING.md) |
| jobs | `internal/jobs` (job board: postings, the public application form, applications handled in the admin panel; retention in `retention.go`) | `features/jobs` (`/jobs`, `/jobs/:slug`), `features/admin/jobs` (`/admin/jobs/*`) | `/api/public/jobs*`, `/api/admin/jobs*` | `job_`, setting `jobs.apply.per_hour` |
| referral | `internal/referral` (invite friends: personal invite codes, qualification worker, bonus storage) | `features/settings` (`/settings/invite`), `features/auth` (`/r/:code`, sign-up note), `features/admin/referral` (user page panel, settings on `/admin/tiers`) | `/api/referral*`, `/api/admin/referral*`, `/api/admin/users/{id}/referral*` | `referral_`, settings `referral.*` (see 5h) |
| books | `internal/books` (the operator's bookkeeping from the whole Stripe account, read-only: monthly Buchungsjournal, summary, Kleinunternehmer status; owner only) | `features/admin/books` (`/admin/books`) | `/api/admin/books*` (store.PermOwner) | `books_`, env `UPLANCEMAIL_BOOKS_STRIPE_KEY` (see docs/BOOKS.md) |
| booking | `internal/booking` (booking pages: weekly availability, public slot picker, sealed bookings, free/busy upload, visitor and owner mail, reminders, retention; tier limit) | `features/booking` (`/settings/booking`, `/book/:slug`, `/book/cancel`), pricing line, `/admin/tiers` field | `/api/booking/*`, `/api/public/booking/*` | `booking_`, settings `booking.*` (see 5i) |

Suggested split into five agents: inbound · outbound · imap · mail · accounts+domains+admin.
Core routes: `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/logout-all`, `GET /api/auth/accounts` (see 5i), `GET /api/me`, `GET /api/session` (the web app's probe: like `/api/me`, but 200 `{"user": null}` instead of 401 without a session), `GET /api/events`, `GET /api/health`.

## 2. Modules

```go
func init() {
    app.Register(app.Module{
        Name:       "outbound",               // = migration owner, table/env/settings prefix
        Migrations: app.SubFS(migrationsFS, "migrations"), // optional; see section 4
        Init:  func(a *app.App) error {...},  // register routes, checks, rules, submitter. No I/O, no goroutines.
        Start: func(ctx context.Context, a *app.App) error {...}, // a.Listen + a.Go; return promptly
        Stop:  func(ctx context.Context) error {...},             // stop accepting, finish in-flight work
    })
}
```

All packages are already linked through `internal/features` — nothing to edit to get loaded. Init order is by
name and must not matter: what another module installs (`a.Outbound`, `a.TLS`) is used from `Start` on, never
captured as a concrete value in `Init` (`a.Outbound` is a `*submit.Switch` and is always safe to hold).
Configuration: `a.Cfg.Getenv("UPLANCEMAIL_<MODULE>_<NAME>")`; instance settings: `Store.GetSetting("<module>.<key>")`.
`a.Cfg.Offline()` is true in tests and with `UPLANCEMAIL_OFFLINE=1`: **no DNS, no outbound SMTP, no ACME** —
degrade to a neutral result or queue without sending. All network access sits behind an interface with a fake.

## 3. Seams

| Seam | Where | Who implements / calls |
|---|---|---|
| `app.Module`, `app.Register`, `App.Listen/Go/Addr` | `internal/app/app.go` | every feature |
| `smtpin.Check` + `ConnectChecker` / `MailChecker` / `RcptChecker` / `DataChecker`, `Pipeline.Add(order, check)`, `Decision` (`Continue`/`Reject`/`TempFail`), `Session.Set/SetConn/Get`, `Message.AddHeader/RemoveHeader/AddScore/MarkSpam`, `Order*`, `CloseNotifier` (`SessionClosed`, once per session incl. connect-stage rejects and STARTTLS restarts) | `internal/smtpin/pipeline.go` | inbound → `a.Inbound.Add` |
| `delivery.Intake` (`Claims`, `Take`), `Service.SetIntake`, `Route.Intake`, `Result.Taken` (claims recipients whose mail a module takes instead of a mailbox, e.g. support tickets) | `internal/delivery/delivery.go` | support → `a.Delivery.SetIntake` |
| `delivery.AddressHook`, `Service.SetAddressHook` (claims recipients before normal lookup, e.g. SRS bounces) | `internal/delivery/delivery.go` | rules |
| `delivery.Rules` (`Plan(ctx, RuleInput) (*Plan, error)`), `Plan{Discard, Mailbox, SpecialUse, Flags, Keywords, After(ctx, tx, msg)}`, `Service.SetRules` | `internal/delivery/delivery.go` | rules → `a.Delivery.SetRules` |
| `delivery.Service.Resolve`, `Deliver(ctx, Envelope, *store.Prepared)`, `UserRoute`, `HasRoom` | `internal/delivery/delivery.go` | smtpin, outbound (local recipients, DSN) |
| `submit.Submitter` (`Submit`, `SubmitTx`), `Submission{Kind: KindUser/KindForward/KindSystem, ...}`, `SourceBooking` + `OnBehalf` (system mail on behalf of a user: the user's checks, scan, bounces; recipient masked once done), optional `TextScanner` (`Switch.ScanText`), `ErrUnavailable`, `ErrSenderRefused`, `ErrNoRecipients`, `*LimitError`, `*RecipientError`, `Switch` | `internal/submit/submit.go` | outbound implements (`a.Outbound.Set`); webmail, rules, delivery call `a.Outbound` |
| `httpapi.Server.Public/User/Admin/Handle`, `HandleHost` (a whole host for another handler), `HandlerFunc`, `UserFrom`, `SessionFrom`, `Decode`, `JSON`, `NoContent`, `Error` + `BadRequest`/`Invalid`/`Conflict`/`ErrNotFound`…, `PathInt64`, `PageParams`, `NewPage`, `Page[T]`, `ClientIP`, `StartSession` | `internal/httpapi/httpapi.go`, `core_handlers.go` | every HTTP feature → `a.API` |
| `httpapi.EventStream` (`NewEventStream`, `Send`, `Ping`), `GET /api/events` | `internal/httpapi/sse.go` | core; features publish on the bus instead |
| `events.Bus.Subscribe/SubscribeAll/Publish`, `Subscription.C/Overflowed/Close`, `Event`, `Type` | `internal/events/events.go` | imap (IDLE), SSE; any feature may publish `"<module>.<what>"` |
| `tlsprov.Provider`, `tlsprov.Register(mode, factory)` | `internal/tlsprov/tlsprov.go` | acme registers; listeners call `a.TLS.TLSConfig()` in `Start` |
| `auth.Service`: `AuthenticateProtocol`, `Login`, `Session`, `SetPassword`, `CreateAppPassword`, `Allow`/`Hit`, `HashPassword`, `VerifyPassword`, `ValidatePassword`, `ClientKey` | `internal/auth` | imap + submission (protocol login), accounts |
| `store.Store` typed API, `Store.Write(func(*Tx))`, `Tx` methods, `Reader()`, `RegisterMigrations` | `internal/store` | everyone |

How mail flows. **In:** smtpin (checks → verdict) or outbound (local recipient) → `Delivery.Deliver` → per user
`Rules.Plan` → one transaction: `Tx.AppendMessage` for every user + `Plan.After` + `Outbound.SubmitTx` for external
alias targets → events. All or nothing; over-quota recipients are skipped while others succeed (reported in `Result`).
**Out:** webmail / submission / rules → `a.Outbound.Submit[Tx]` → queue row (`tx.RetainBlob`) → remote MX, or
`Delivery.Deliver` for local recipients → DSN on permanent failure. `KindUser` must pass `Store.CanSendAs` and `Store.UserLimits`.

**International addresses (EAI, RFC 6531/6532/6855): received and sent.** The MX (port 25 only) offers
SMTPUTF8: a sender with a UTF-8 local part and/or a U-label domain is taken (it must be valid UTF-8; it goes into
`Return-Path` as sent, `Received` says `with UTF8SMTP[S]`), and header fields in raw UTF-8 are stored and parsed as
they are, sealed or not. Lookups and comparisons use the A-label (`store.SplitAddress`, `store.ASCIIDomainAddress`:
SPF sender, DMARC From domain, DKIM key name and `d=` alignment, greylist triplet). No local part on this server is
UTF-8: such an RCPT for our domains is `550 5.1.1`, also under a catch-all (the queue answers a local one the same).
**Sending** (`internal/outbound/eai.go`): webmail, submission (587/465 offer SMTPUTF8; `Received` says
`with UTF8SMTPSA`) and vacation replies take a recipient with a UTF-8 local part (`store.SendableLocalPart`: valid
UTF-8, at most 64 octets, no controls, spaces or invisible formatting). Webmail writes it raw in `To`/`Cc` (RFC 6532,
never an encoded-word; the domain as A-labels). A transaction whose envelope has such an address, or whose message has
one in an address field, goes out with `MAIL FROM:<…> SMTPUTF8`; such recipients get their own transaction, so ASCII
recipients of the same domain never depend on it. An MX without SMTPUTF8 gets nothing (no downgrade): the recipients
fail for good with `5.6.7` (envelope) or `5.6.9` (address field only), which does not count toward the bounce flag,
and the DSN is a `message/global-delivery-status` with `Final-Recipient: utf-8; …` (RFC 6533). Mail without such an
address goes out exactly as before, without the parameter. Forwards are the exception: the SRS form of an
internationalized sender would be a UTF-8 local part at our domain, which smtpin refuses, so no bounce could come
back. A forward-only recipient therefore refuses such a sender at RCPT (`553 5.6.7`), an alias that also files a
copy skips the forward (`Result.NotForwardedEAI`) and rule forwards are skipped (the copy is kept). An IDN domain with
an ASCII local part is sent as A-labels, in the envelope and in webmail's header. IMAP: `ENABLE UTF8=ACCEPT` (or IMAP4rev2)
gets UTF-8 strings; any other client gets an all-ASCII ENVELOPE (subject and names RFC 2047-encoded, IDN hosts as
A-labels, an address with a UTF-8 local part as `invalid@internationalized-address.invalid` with the original in the
display name, RFC 6858 2.1). `BODY[]` and header sections are served as stored to every client (8-bit octets inside
literals; no RFC 6858 surrogate message, no `DOWNGRADED` response code).

## 4. Store and migrations

Rules: one writer (`Store.Write` serializes everything; no slow I/O inside), readers on a pool (`Store.Reader()`,
query-only). **Core tables are written only through the typed methods** (they keep UID/MODSEQ, counters, quota,
blob refcounts and events consistent); reading them through `Reader()` is fine. A feature composes core mutations
with writes to its own tables in one transaction through the `*Tx` methods (`tx.AppendMessage`, `tx.StoreFlags`,
`tx.CopyMessages`, `tx.MoveMessages`, `tx.Expunge`, `tx.CreateMailbox`, `tx.CreateUser`, `tx.RetainBlob`/`ReleaseBlob`,
`tx.Audit`, `tx.RecordRateEvents`, `tx.Emit`). Sentinel errors: `ErrNotFound`, `ErrExists`, `ErrInvalid`,
`ErrQuotaExceeded`, `ErrTooLarge`. Timestamps are unix ms in SQL, `time.Time` in Go. Always resolve client-supplied
ids through the user-scoped getters (`MailboxByID(userID, id)`, `MessageByID(userID, id)`).

**Migration namespaces.** Table `schema_migrations(owner, version, name, checksum, applied_at)`. Each owner has its
own numbering: core in `internal/store/migrations/core/NNNN_*.sql`, a feature in `<its package>/migrations/NNNN_name.sql`,
embedded (`//go:embed migrations/*.sql`) and passed as `Module.Migrations: app.SubFS(fs, "migrations")`. Owner = module name. Files run in
version order, core first, each in its own transaction; applied files are immutable (checksum) and new files must be
numbered above the highest applied one. A feature creates only objects named `<owner>_*`, may reference core tables by
foreign key, and never alters core tables. `0001_init.sql` of core is the locked baseline; core changes are `0002_…`.

Schema overview (`internal/store/migrations/core/0001_init.sql`):

| Area | Tables | Notes |
|---|---|---|
| accounts | `tiers`, `users`, `domains`, `addresses`, `address_forwards`, `app_passwords`, `sessions` | user = login + primary `mailbox` address + default mailboxes + default identity. `domains.kind` `platform`/`user` (owner, verify token, DKIM key); mail only for verified domains. `addresses.kind` `mailbox`/`alias`/`catchall` (`*`), `user_id` NULL = forward-only. `+tag` resolves to the base address. |
| mail | `mailboxes`, `messages`, `expunged`, `threads`, `thread_refs`, `blobs`, `message_fts` | per mailbox `uidvalidity`, `uidnext`, `highest_modseq`, `subscribed`, `special_use` (inbox/sent/drafts/junk/trash/archive), trigger-kept `total`/`unseen`. Per message `uid`, `modseq`, `flags` bitmask (Seen 1, Answered 2, Flagged 4, Deleted 8, Draft 16), `keywords`, cached envelope/preview. `messages.id` is the web id and **changes on move** (`CopyResult.DstID`). `expunged` = tombstones (30 days) for QRESYNC/web sync. One blob + one FTS5 row per distinct message, refcounted. Quota: `users.quota_bytes` (0 = unlimited) vs trigger-kept `used_bytes`. |
| settings | `reserved_names`, `identities`, `signatures`, `user_vacation`, `user_forwarding`, `user_forward_targets`, `user_filters`, `user_settings`, `settings` | typed API in `usersettings.go`: `SignupEnabled`, `IsReservedName`, tiers (`DefaultTier`, `SaveTier`, `SetUserTier`, `UserLimits`, `SetUserSendLimits`; count limits `-1` = unlimited), `CanSendAs`, `ListIdentities`/`SaveIdentity`, signatures, `GetVacation`/`SetVacation`, `GetForwarding`/`SetForwarding`/`SetForwardTargetVerified`, `ListFilters`/`SaveFilter`/`ReorderFilters` (`Filter*` constants name fields, ops, actions), `UserSettings`. |
| misc | `counters`, `rate_limit_events`, `audit_log` | rate buckets `"<owner>:<what>:<who>"`, kept 48 h, never named after an IP address or anything a client typed (those limits use the in-memory `auth.Service.Allow/Hit`); `Store.Audit` for security-relevant actions (kept 12 months, no IP). |

IMAP mapping (LIST, SELECT, FETCH, STORE, COPY/MOVE, EXPUNGE, SEARCH, CONDSTORE/QRESYNC, IDLE): see `internal/imap/module.go`.

## 5. HTTP conventions

- **Routing:** `a.API.Public|User|Admin("METHOD /api/path/{id}", handler)` in `Init`; `net/http` patterns. A duplicate
  pattern panics at startup, so stay inside your prefixes. Handlers are `func(w, r) error`.
- **Auth:** cookie `um_session` (HttpOnly, SameSite=Lax) set by login; with Secure cookies (prod, onion) `__Host-um_session` only (Secure, Path=/, no Domain: a sibling host such as the payment origin cannot plant it; `Server.SessionToken`). With several accounts in one browser each has its own cookie (`…_1` to `…_4`) and the request names its slot (section 5i); everything below is about the slot's session only. `User` routes need a session,
  `Admin` routes an admin; the user is `httpapi.UserFrom(r.Context())` — never trust ids from the body for ownership.
- **CSRF:** two layers, both automatic for you: `http.CrossOriginProtection` refuses cross-site unsafe requests on every
  route; `User`/`Admin` routes additionally require `X-CSRF-Token` = the session's token (from login / `GET /api/me`) on
  non-GET methods. `Decode` only accepts `Content-Type: application/json`. GET must never change state.
- **Errors:** return an error; never write failures yourself. Body is always
  `{"error":{"code":"snake_case","message":"For humans.","fields":{"field":"why"}}}` (`fields` only for 422).
  `httpapi.BadRequest(code,msg)` 400 · `ErrUnauthorized` 401 · `ErrForbidden` 403 · `ErrNotFound` 404 ·
  `Conflict(code,msg)` 409 · `Invalid(fields)` 422 · rate limits 429 + `Retry-After`. Store, auth and submit
  sentinels map automatically (`store.ErrNotFound` → 404, `ErrExists` → 409, `ErrInvalid` → 400, quota → 507,
  `submit.LimitError` → 429, …); anything else is logged and becomes an opaque 500 `internal`.
- **JSON:** camelCase keys, integer ids, RFC 3339 UTC timestamps, `[]` not `null` for empty lists, 204 for "done".
  DTO structs live in the feature package; mirror them in the feature's `types.ts`.
- **Pagination:** `limit, cursor, err := httpapi.PageParams(r, 50, 200)`; fetch `limit+1` rows; answer
  `httpapi.NewPage(rows, limit, toDTO, cursorOf)` → `{"items":[...],"nextCursor":"opaque"|null}`. Message lists use
  `store.Cursor` (newest first by `(internal_date, id)`); elsewhere the cursor is usually the last id.
- **Push (SSE):** `GET /api/events` streams the signed-in user's bus events as `event: <type>` / `data: <Event JSON>`,
  plus `ready` (connected), `resync` (events were dropped: reload) and `unauthorized`. Events are notifications; clients
  re-fetch. To push something new, publish on the bus (`a.Bus.Publish(events.Event{Type: "outbound.failed", UserID: id, Data: ...})`).
  A handler that keeps its own response open (`httpapi.NewEventStream`) must return when `a.API.Closing()` is closed.
- **Security headers:** set globally. Everything under `/api/` is served with a sandboxing CSP, so a response can never
  run as a page in our origin; attachment downloads should still send `Content-Disposition: attachment`. Message HTML is
  attacker-controlled: sanitize server-side (bluemonday) **and** render it in a sandboxed iframe.
- **Client IP:** `a.API.ClientIP(r)` (understands the trusted proxy, i.e. Traefik). For in-memory rate limits only, see Privacy.

## 5a. Privacy (Mullvad-style; binding for every feature)

- **No IP address on disk.** Never store a client's or a connecting server's address: not in a table, a JSON blob, a
  file, a rate-limit bucket of the store, a bus event or a message you generate. Limits per client go through
  `auth.Service.Allow/Hit/Take` (memory only); so do the per-client connection caps of every listener
  (`internal/netlimit`: SMTP, submission, IMAP, HTTP and HTTPS). Two exceptions, both addresses of mail servers and
  never of users:
  - Inbound MX `Received` fields (part of the message); authenticated submissions get a trace field without any
    `from` clause (`outbound/submission.go`).
  - DMARC aggregate reports (`internal/dmarcreports`): Google, Microsoft and other receivers report which **sending
    mail servers** sent mail in a domain's name, and the admin needs those addresses to see which server fails SPF or
    DKIM. They are kept in `dmarcreports_records.source_ip` and `dmarcreports_rdns.ip` (the reverse DNS cache, pruned
    with the reports: an address no stored record names is deleted) and are
    the only address columns in the schema (`ipColumnAllowed` in `internal/e2e/privacy_test.go`). TLS-RPT reports are
    stored without addresses. User-facing texts say "keine IP-Adressen von Nutzern", never "keine IP-Adressen".
    Report mail counts only when our MX's topmost `Authentication-Results` says `dmarc=pass` (local deliveries of
    users' mail carry `<host>; none` on top); the dedupe key is scoped by the sender's organizational domain
    (dmarcreports migration 0003 `sender`, stored report id `<sender>:<id>`), mail without a verdict of ours (put
    there by the mailbox owner) is stored unscoped. At most 100,000 records per mail, written 5,000 per transaction.
- **Errors and reports that name an address** (a dial error, a diagnostics report) go through `logip.Scrub` before
  they are stored or returned; it finds addresses also when glued to other text (`client:1.2.3.4`, `ip:2001:db8::1`).
- **Not in the process log either.** The root logger is wrapped in `logip.Handler`, which replaces addresses in
  messages, strings and errors; log a client address only through `logip.Attr` (dropped unless
  `UPLANCEMAIL_DEV_LOG_CLIENT_IPS=1`, a development switch) and greeting names through `logip.HELO`.
  `internal/e2e/privacy_test.go` scans the whole schema for address columns.
- **Account numbers.** Every user has a random 34-character account number (`internal/accountnum`, Crockford base32);
  the web sign-in takes it (and the email address while the instance setting `auth.web_email_login` is on, the default
  for the transition). Mail apps (IMAP, SMTP, DAV) sign in with the address. Which identifier names which account is
  decided in `auth.Service.ResolveLogin` only. No real name is required anywhere; the display name is optional.
- **Legal texts** (`web/src/features/legal`) state retention periods and hosting facts; change them together with the
  code. Statements about a RAM-only host depend on `GET /api/legal` `hostRamOnly` (env `UPLANCEMAIL_HOST_RAM_ONLY=1`).
- **No operator identity over Tor.** A request through the onion service (`httpapi.IsOnion`: the onion listener's
  connection marker, or a `.onion` Host) gets `GET /api/legal` without operator data (`operator` empty, `configured`
  false, `onion: true`; `clearnetUrl` = the public origin, on clearnet too), `PUT /api/admin/legal` is refused there,
  and so are purchases (`POST /api/billing/pay-link|change|resume|portal`: 403 `onion_not_supported`). The web app
  (`features/legal/clearnet.tsx`, `isOnion()`) links Impressum, privacy policy, terms and the contract pages to the
  clearnet site and shows only that link on those routes (`ClearnetGate`); pricing shows prices without buy buttons,
  `/settings/plan` is read-only. Whitepaper and transparency report stay readable on the onion host.

## 5b. Hide-my-email aliases (`internal/aliases`)

- **Model.** An alias is an ordinary core `addresses` row (kind `alias`, `user_id` = owner), so delivery, rules,
  sealing (docs/E2EE.md) and `CanSendAs` treat it like any alias. `aliases_aliases` adds the label and counters
  (`received`, `last_received_at`; nothing about the mail itself), `aliases_tier_limits` the per-tier cap.
  The local part is `<adjective>.<noun>.<4 digits>` (`words.go`, crypto/rand), collision-checked, never a reserved
  name or containing one as a word. Platform domains only (verified; `aliases.domains` JSON array restricts them).
- **Send-as.** Creating or enabling an alias adds a send-as identity without display name (`Tx.SaveIdentity`);
  disabling or deleting removes it (`Tx.RemoveIdentityAddress`, which moves the default back to the mailbox address).
  Compose lists it through `/api/send/identities` like any identity.
- **Disabled / deleted.** Disabled = `addresses.enabled = 0`: SMTP answers RCPT with `550 5.1.1 Recipient rejected`,
  the same reply as for an unknown address (smtpin `errNoUser`). Delete removes the address and identity;
  `aliases_issued` keeps the address forever (no user link) and the trigger `aliases_issued_guard` refuses any new
  `addresses` row for it, from every path (signup also reports it as taken).
- **Counters.** `delivery.Service.SetReceiptHook`: called inside the delivery transaction for every served local
  recipient; errors are logged and never stop delivery.
- **Limits.** Active aliases: `aliases_tier_limits.max_active`, else setting `aliases.max_active` (default 50;
  -1 = unlimited; edited on `/admin/tiers`). Creations per user: `aliases.create_per_hour` (10) and
  `aliases.create_per_day` (30), in memory (`auth.Service.Take`), 429 when exceeded. Over the cap: 409 `alias_limit`.
- **Sanctions (spam block, bounce rate).** Mail sent from one of the user's own aliases is judged per alias, not
  per account (`outbound/aliasblock.go`, `aliases/sendblock.go`). Its spam blocks (holds and rejects not approved,
  `outbound_spam.alias`) count toward `blockLimit` within `blockWindowHours` for that alias, and its recipients and
  bounces go to the alias's own rate buckets (`outbound:alias:…`, `outbound:alias-bounce:…`; same `BOUNCE_MIN` and
  `BOUNCE_RATE`). At the limit the alias is blocked for sending (`aliases_aliases.send_blocked`, a flag without a
  time): submissions from it (+tag included, or with it as header From) are refused with 554 5.7.1 / 403
  `alias_send_blocked`; it still receives; only deleting it clears the block. None of this counts toward the
  account: no `outbound_spam_suspensions` row, no `outbound_flags` row, and the account suspension count leaves
  hidden rows out. A suspension or flag (stored, audited and alerted with the user id, in the same millisecond as
  the alias's hidden spam row) would tie the two together.
  - The owner is told: the event `aliases.send_blocked {alias, cause}` to their sessions, and a notice mail in
    German and English ("Dein Alias … wurde wegen Spam-Verdacht für den Versand gesperrt") queued to the alias
    itself, which reaches the owner (Web Push included) and is hidden in the queue and the delivery log like any
    mail to an alias. There is no per-user Telegram channel. The submission error itself already says why.
  - Administrators see only that an alias was blocked: the audit entry `outbound.alias_blocked` (no user, target
    `alias`, detail `{cause, blocked}` = the number of aliases blocked so far) and the in-app alert of the same name,
    with no address and no user. The spam log rows of the alias show no user, as before.
  - Abuse: each block is a strike for the owner (`aliases_strikes`: user and day only, no alias). With
    `aliases.send_block_strikes` (default 3; 0 = off) strikes within 30 days, creating aliases is refused
    (403 `alias_creation_suspended`), so throwaway aliases are no way around the spam block; together with the
    creation limits above a user can burn at most a few aliases a month. The account's own mail is unaffected,
    and nothing in an admin view relates the strikes to aliases. Spam scanning only runs for senders the user may
    send as, so nobody can push blocks onto someone else's alias.
- **Admin.** (See also "What administrators see" below.) `GET /api/admin/users/{id}` returns `hideAliases {active, total, limit}`; the alias addresses are not
  listed there. Another user's alias is 404 on every route. The domain address API (`/api/domains/{id}/aliases`:
  list, update, delete; the domain's alias count) leaves hide-my-email aliases out for everyone, domain and global
  admins included (`aliases.HiddenOn`, `IsHidden`: a live `aliases_aliases` row or an issued address); only the
  owner manages them, through `/api/aliases`. A domain's catch-all never takes mail for a disabled or deleted alias
  (`delivery.Resolve`: refused like an unknown address). The Poste.io import refuses issued addresses.
- **Unlinkability.** Nothing sent from an alias names the account address or the account key, so no recipient can
  tie an alias to the account or two aliases to each other. `/api/send/identities` marks aliases `hidden`.
  - End to end (docs/E2EE.md, stage C): not signed, encrypted to the recipients only; the Sent copy is a second
    PGP/MIME message encrypted to the user alone (`sentCopy` of `/api/mail/send-encrypted`, outbox column
    `sent_blob_id` for scheduled ones). The server refuses alias mail whose session keys name one of the user's keys
    (`alias_own_key`) or that lacks the Sent copy (`sent_copy_required`). Compose says "encrypted, not signed".
  - Envelope: when a header From or Sender is an alias (+tag included), every submission path (web send,
    scheduled, `/api/mail/send-encrypted`, SMTP submission, anything through `outbound.Queue`) makes the envelope
    sender that alias (`Queue.alignEnvelope`, base address unless the envelope already is the alias), so the admin
    queue and the recipient's Return-Path never pair the account with it, and bounces go to the alias (which
    delivers to the owner). An alias next to another address in From or Sender is refused (`ErrSenderRefused`:
    SMTP 553, HTTP sender refused). An alias envelope sender under a From that is no alias becomes that From.
  - Plain mail: envelope sender, Return-Path and DSNs are the alias; Message-ID is random on the alias's domain
    (queue: on the host name); no Autocrypt (`wkd.MinimalKey` has no user ID for an alias); the identity has no name,
    reply-to or signature unless the user sets one.
  - Replies and forwards go out from the identity the message reached (`fromIdentity.ts`: own From, To, Cc;
    +tag aware), so mail received on an alias is answered from it. One envelope that reaches a user through
    several addresses stores one copy, whose `delivered_to` never depends on the RCPT order: a hide-my-email alias
    (`aliases_issued`, via `delivery.SetHiddenCheck`) always wins, then the mailbox address, an ordinary alias, a
    catch-all (ties: lowest address). Re-filed copies (snooze wake, `/s/` replies) keep or set it.
  - A reply or forward (`replyToId`/`forwardOfId`) to mail that reached an alias that is now disabled or deleted is
    refused with 409 `alias_lost` when From is empty or the account address (`aliases.CheckReplyFrom`: `/api/send`,
    scheduled, `/api/mail/send-encrypted`, `/api/secure/messages`). Mail without `delivered_to` (the user's own Sent
    copies) is checked by its From (`aliases.SentFrom`: the user's own live or disabled alias only; someone else's
    alias is not theirs, and a From never reads as "deleted", since `aliases_issued` has no owner and a forged From
    via IMAP APPEND would otherwise tell whether an address was ever an alias); the message detail reports it as
    `fromAliasState`. In Sent and Drafts a From that is neither the account address nor a current send-as identity
    of the user's reads `gone` (`aliases.FromState`; e.g. an alias since deleted, and the same for any forged From,
    so it depends only on the user's own identities) and is refused like a lost alias. Compose then preselects no From at all (not another alias, which would
    link the two), says why, and for a disabled alias links "Alias wieder aktivieren". A plain draft keeps its
    `replyToId`/`forwardOfId` (`webmail_draft_refs`), so its send is checked too.
  - No vacation auto-reply for mail to an alias (`rules`: if any envelope recipient of the copy, `RuleInput.Rcpts`,
    is or was one, +tag included); a password message from an alias names the alias only and
    its `/s/` page offers no reply (the account key would link it); filter forwards keep the SRS sender on the
    alias's domain. Calendar replies are not sent by the server.
- **What administrators see.** The server must know alias → account to deliver mail, so whoever runs it (database
  or root access, a backup) can always link the two; docs/E2EE.md says so ("Aliases and the operator"). The admin
  UI and admin APIs do not show the link, nor let another admin, support staff or someone glancing at the screen
  infer it:
  - Outbound queue (`/api/admin/outbound/queue`, detail, held spam review `/api/admin/outbound/spam/*`): a message
    sent from an alias (envelope or any header From, +tag included), a forward of mail an alias received, or a DSN
    back to one is marked at submission (`outbound_messages.hidden`, `outbound_spam.hidden`;
    `Queue.hiddenSubmission`, a lookup error counts as hidden; migration 0006 marks older rows). It shows
    `userId` 0 and no account email; a forward also hides `forwardedFor` and its Message-ID. `?userId=` (queue and
    spam log) leaves hidden rows out. The `outbound.spam_held`/`spam_rejected` audit entry and the "held" alert name
    no user. The row keeps `user_id` internally for sending and billing; the alias's blocks count for the alias
    ("Sanctions" above), never toward the account's suspension.
  - Delivery log (`internal/logs`, `/api/admin/logs/delivery`): an inbound transaction with an issued alias among its
    RCPTs (`aliases.Issued`, +tag included) is logged with one entry per RCPT carrying only the transaction status
    (`{rcpt, status}`): no `userId`, no mailbox, no junk/discard mark, no over-quota list. Delivery keeps one copy
    per user and the alias wins it, so per-user entries would show whether [alias, guessed address] reach the same
    account (one entry) or not (two). A message sent from an alias, or a DSN to one, has no `userId`; a filter
    forward of mail to one has no `userId`, no `forwardedFor` and no Message-ID (which would relate it to the
    alias's inbound row). Rows written before this rule age out with the log retention.
  - Per-user daily counters (`logs_daily`, `/api/admin/logs/users/{id}/stats`): mail sent from an alias is not
    counted; a copy filed through an alias is counted for the owner only when an ordinary RCPT of the same
    transaction reaches them too (`receivedUsers`), so a probe [alias, X] moves X's counter the same way whether
    or not X owns the alias; local queue deliveries to an alias are not counted.
  - Not hidden, by nature: the owner's storage use and quota, message and mailbox counts
    (`/api/admin/users/{id}`), the timing of an alias's traffic next to the owner's sign-ins, and the account's
    send limits (alias mail counts toward the hour/day limits and queue bytes of the billing user). These are side
    channels, not a stated link.
  - Inherent side channel, kept on purpose: mail to an alias gets the owner's mailbox replies. An over-quota
    mailbox is refused at RCPT with 452 4.2.2 "Mailbox full" (smtpin), and a queue delivery to an alias of a full
    mailbox is deferred with 4.2.2 "Mailbox full", exactly as for the account address. Senders (and anyone probing) need the correct
    SMTP code to retry or give up, so whoever can fill or watch the owner's quota can see that an alias and the
    account fill up together. Disguising the code would break delivery for everyone; it stays.
  - Migration 0006 marks older rows by what they stored: queue entries by envelope, header From, forward and DSN
    recipient; spam entries through their queue entry or by envelope. A reject at submission (`message_id` 0) has
    no queue entry and `outbound_spam` keeps no header From, so an older reject whose alias was only in the header
    stays unmarked until it ages out (spam log retention). Since `alignEnvelope` such mail has the alias as envelope.
- **Domain administrators are invited, never granted** (`internal/domains`, `invites.go`, migration 0006). The owner's
  `POST /api/domains/{id}/admins {email}` answers 202 for every address and stores an invitation (7 days); only an
  active, non-staff account is bound to it by user id, so the answer and the owner's pending list never show whether
  an address has an account. The invited user sees a card in the app (`GET /api/domains/invites`) and accepts or
  declines (`POST /api/domains/invites/{id}/accept|decline`; another user gets 404). Accepting is the grant
  (`domain.admin.add`); the owner lists and revokes pending ones (`GET`/`DELETE /api/domains/{id}/admins/invites[/{iid}]`). Active plus pending admins are capped at 50, attempts at
  20 per hour. The CLI's direct grant is unchanged.
- **Outside forwards kept at the upgrade** (`internal/domains`, `forwardreview.go`; not hide-my-email aliases, but
  the same concern: who receives mail for an address). Every outside forward must be a confirmed target of the
  domain owner or a domain administrator, or approved by an operator (`domains_forward_approvals`). Domains migration
  0005 approved the forwards that existed at the upgrade (the Poste.io import, operators, and possibly an attacker's
  leftover from before confirmations) with `needs_review = 1`, so no imported forward loses mail. Admin → Domains
  lists them under "Weiterleitungen prüfen" / "Review forwards" (`GET /api/admin/forward-reviews`) with Approve
  (`POST …/approve {addressId, target}`: `needs_review = 0`) and Remove (`POST …/remove`: the target leaves
  `address_forwards`; an address with no mailbox and no other destination is deleted). Each decision is audited
  (`domain.forward.approve` / `domain.forward.remove`); the admin dashboard shows the count (`/api/admin/stats`
  `forwardReviews`) until the list is empty. Approvals made after the upgrade (a global admin on the domain API,
  the CLI) are decisions already: `needs_review = 0`.

## 5c. News, status page and Telegram bot (`internal/news`)

- **Posts.** `/admin/news` writes a post (optional title, plain text up to 3,500 characters, optional https link) to the
  Telegram group (`sendMessage`, `parse_mode` HTML with `& < >` escaped, optional pin), Discord (webhook embed,
  `?wait=true` for the message id, `allowed_mentions: {parse: []}`) and/or the homepage. `news_deliveries` keeps the
  remote message id per channel, so edit (`editMessageText`, webhook `PATCH`) and delete (`deleteMessage`, webhook
  `DELETE`) reach the same message; retry redoes only what is out of step. Calls are made by the server only, to
  `api.telegram.org` and the validated `discord.com`/`discordapp.com` webhook, with a timeout, one retry and size caps.
  A send (it creates a message) is not retried after a 5xx or a dropped connection: the latter leaves the delivery
  `unknown` ("Status unbekannt – bitte im Kanal prüfen"), sent again only by the admin's retry. A delivery without a
  stored target (sent before it was recorded) is not edited or deleted. A queued subscriber fan-out sends the post as
  it is when its turn comes, and nothing if it was deleted.
  Tokens and webhook URLs are never logged, stored or returned (`config.redact`). Audit: `news.publish`, `news.draft`,
  `news.edit`, `news.retry`, `news.delete`, `news.telegram_webhook`, `status.*`.
- **English in public.** Everything public is English: posts to Telegram, Discord and the homepage, `/news.atom`,
  the texts on `/status`, automatic status posts and bot replies in groups (`publicLang`). The app UI stays German
  by default; owner DMs and the bot in private chats keep their language. The admin editors say so.
- **Public.** `GET /api/public/news` (latest 5 homepage posts) and `/news.atom` (20) are cached in memory with an ETag
  and limited per client in memory; the homepage renders them as text.
- **Release notes.** `internal/news/releasenotes/vX.Y.Z.md` (`## de` / `## en`, embedded). A new running version
  (`app.Version`, setting `news.release_seen`) with an entry becomes a draft "What's new in vX.Y.Z" from the `## en` part; nothing is published
  automatically; the owner gets a Telegram DM (`UPLANCEMAIL_TELEGRAM_ADMIN_CHAT`, a positive private chat id).
- **Status.** `/status` (`GET /api/public/status`, cached): state per service (Receiving mail, Sending mail, Web app,
  Mail apps (IMAP), Calendar & contacts), active incidents, upcoming maintenance, 30 days of history. Admins create
  maintenance windows and incidents with updates and "behoben", each optionally posted to the channels. Automatic
  checks every minute: SMTP and IMAP greet on loopback, `/api/health` answers, the outbound queue moves, the data
  volume has room, the TLS certificate is valid for 7 more days. Failing `status.fail_minutes` (10) in a row opens
  one incident per check, passing `status.recover_minutes` (5) in a row resolves it; any pass resets the failure
  clock, so flapping opens nothing. `status.auto_publish`: `auto` (default) posts to the channels, `owner` only
  DMs the owner, `off` only records it. Public texts name the service, never a check, address or error.
  **A full outage of the server cannot be reported by the server itself: use an external monitor for that.**
- **Bot.** `POST /api/telegram/webhook`, registered by `setWebhook` with a random `secret_token` (setting
  `news.telegram_secret`, compared in constant time; wrong or missing → 401) and `allowed_updates: ["message"]`,
  on start (token set and https public URL) or by the admin button; `setMyCommands` in de and en. Private chats:
  `/start` `/help` `/status` `/news` `/subscribe` `/unsubscribe` `/stop`; groups: only `/status` and `/news`
  addressed as `/cmd@bot` (privacy mode stays on). Private chats answer in the user's `language_code` (de, else en), groups in English, rate-limited
  per chat in memory. A subscriber is only a chat id and a language (`news_tg_subscribers`); a chat that blocks the
  bot (403) is removed. No message text or name is stored or logged.

## 5d. Discord account linking (`internal/discord`)

- **What.** Settings → Profil/Konto (`/settings/account`, the same page as `/settings/profile`) has a "Discord" section:
  "Mit Discord verbinden", then "Verbunden als <name>", the roles and "Verbindung trennen", plus the privacy text. It is
  hidden unless the feature is configured and switched on (a linked account still sees it, to disconnect).
  `/admin/discord` ("Discord-Verknüpfung") shows the configuration, the **number** of links (never a list), the role
  ids, the last sync and "Rollen jetzt abgleichen". Web: `features/settings/DiscordSection.tsx`, `features/admin/discord`.
- **Flow** (OAuth2 authorization code, Discord as confidential client). `POST /api/account/discord/start` (user, CSRF)
  returns `https://discord.com/oauth2/authorize?…` with scopes `identify guilds.join`, `prompt=consent`, the fixed
  redirect `<PUBLIC_URL>/api/discord/callback` and a `state` of 256 random bits, kept in memory for 10 minutes, bound
  to the user and the session, single use. `GET /api/discord/callback` is a `Public` route so the browser always lands
  on `/settings/account?discord=linked` or `?discord=error&reason=state|session|denied|unavailable|discord|taken|join|rate`;
  the session middleware still runs (a restricted session, password change required, is seen as signed out →
  `session`). It takes the state, exchanges the code at `discord.com/api/oauth2/token` (HTTP Basic with client id and
  secret), reads `/users/@me`, refuses a Discord id linked to another account (`taken`), adds the user to the guild
  (`PUT /guilds/{g}/members/{id}` with their access token, bot token), stores the link, gives the roles (`PUT
  …/roles/{role}`) and revokes the access token. The token is never stored. `DELETE /api/account/discord` unlinks.
- **Data.** `discord_links(user_id PK, discord_user_id UNIQUE, linked_at)`: the Discord id only; the name is fetched
  through the bot (`GET /users/{id}`) for the settings page and cached in memory for 10 minutes (a failed lookup for 1
  minute; concurrent lookups of one id share one call). Every end of a link
  (the route, `ON DELETE CASCADE` of any account deletion path, a relink) queues the id in `discord_unlinks` by the
  trigger `discord_links_ended`; the worker takes the roles back (`DELETE …/roles/{role}`) and drops the row (after
  success, a relink, or 7 days). A refused row waits `next_attempt_at` (1 min, doubled, at most 6 h), so it never blocks
  the rows behind it; a 403 or 429 stops the batch (one warning per batch). A relink during the removal gives the roles
  back (or a resync does); a relink that drops a queued row requests a resync. `discord_excluded` is the sticky register of accounts that are not people.
- **Roles.** "Verified" (`discord.role_verified`) for every link; "Early Adopter" (`discord.role_early_adopter`) for
  rank ≤ `discord.early_adopter_count` (default 100). Rank = `users.id` (AUTOINCREMENT: monotonic, never reused, so a
  deleted account keeps its slot) minus the excluded accounts before it. Excluded (no "kind" column exists, so by
  address): accounts whose local part is a reserved name (`postmaster@`, `support@`, `noreply@`, `root@`, `admin@`, …)
  and the support and DMARC report mailboxes (`support.addresses`, `dmarcreports.mailboxes`, as in
  `keyring.ExemptDMARC`). Forward-only addresses are no accounts. The worker resyncs daily and after every settings
  change (`GET` member, then only the missing/extra roles; a member who left the guild, 404 10007, is skipped; a
  replaced role id is taken back from everyone: it is kept in
  `discord_retired_roles` until a resync without failures, with the feature on and the unlink queue empty, has done so); `POST /api/admin/discord/sync` runs one now.
- **Config.** Env `UPLANCEMAIL_DISCORD_CLIENT_ID`, `_CLIENT_SECRET`, `_BOT_TOKEN`, `_GUILD_ID` (+ `UPLANCEMAIL_PUBLIC_URL`);
  settings `discord.enabled` (default off) and the three above, edited on `/admin/discord` (`GET`/`PUT
  /api/admin/discord`; ids validated as snowflakes). Only `https://discord.com` is called, 10 s timeout, 64 KiB answer
  cap, one retry after a short 429; after any 429 no call of the module goes out until its Retry-After has passed. Secrets are never logged, stored or returned (errors pass `redact`); logs and
  audit entries (`discord.link`, `discord.unlink`, `discord.settings`, `discord.sync`) carry no Discord id.
  Rate limits in memory: start 10/h and unlink 10/h per user, status 30/min per user, callback 20/h per user (or per
  client when signed out); at most 3 live states per user (a new start drops the oldest).
- **Owner setup.** (1) Discord Developer Portal → your application → OAuth2 → Redirects: add
  `<PUBLIC_URL>/api/discord/callback`. (2) OAuth2 → Reset Secret: create a new client secret and enter it yourself on
  the server as `UPLANCEMAIL_DISCORD_CLIENT_SECRET` (with the client id, the bot token of the same app and the server
  id), then restart. (3) Invite the bot with "Manage Roles" and "Create Invite"; in Server Settings → Roles drag the
  bot's role above "Verified" and "Early Adopter". (4) On `/admin/discord` enter both role ids (Developer Mode →
  right-click the role → Copy Role ID), switch it on, save; the roles are synced at once.

## 5e. Bulk senders: sending pools (`internal/outbound`, docs/BULK.md)

- **Pools.** `UPLANCEMAIL_OUTBOUND_POOLS` names sets of extra IPv4 addresses with their EHLO/PTR names
  (`outbound/sendpool`, no dependencies, shared with admin, domains and diagnostics). An account gets one through
  `users.send_pool` (NULL = the tier's, '' = main) or `tiers.send_pool` (core migration 0011, `store.SendPolicy`);
  mailboxes on a customer domain follow the paying account. Only KindUser bulk mail (List-Unsubscribe, List-Id,
  Precedence bulk/list/junk, or `POOL_BULK_RCPTS` recipients) whose every sender domain is a verified domain owned by
  the paying account uses it, decided at submission (`outbound_messages.pool`); everything else, platform domains and
  the account's personal mail included, leaves through the main address exactly as before, with the normal limits.
  Pool mail has its own limits (`users.pool_send_per_*`, core migration 0012, bucket `outbound:pool:<id>`). One active address per pool (`outbound_pool_active`,
  switched on `/admin/pools`), no round robin; an unconfigured pool never falls back to the main address.
- **Worker.** Its own scan pass and slots (`POOL_WORKERS`, `POOL_PER_DOMAIN`); the dialer is bound to the pool
  address (`netDeps.dialFrom`), EHLO is its host name, IPv4 only. Warm-up cap per address and UTC day
  (`outbound_pool_daily`, counts only; a day counts only at half its cap or more; after more than 30 days without
  sends the warm-up starts again at day 0): over it recipients wait for the
  next day (`wait_ms` extends the give-up deadline), never an attempt or a bounce.
- **Unsubscribe.** Pool mail without its own `List-Unsubscribe` gets a per-recipient RFC 8058 link `/u/<token>`
  (sealed account id, per-sender recipient hash, MAC; no address); `POST` (raw route, exempt from the cross-origin
  check via `httpapi.Server.AllowCrossOrigin`, no session) suppresses, `GET` only shows a confirm page.
  `outbound_suppressions` keeps `HMAC(key, account || lowercased address)`, never the address; suppressed recipients
  are skipped at submission (`submit.Receipt.Skipped` / `Undeliverable`) for the account's pool mail and for any other
  bulk mail of an account with a pool (the newsletter from the main address); its personal and transactional mail
  is not affected. `/u/` limits: invalid tokens per client (30/min) and globally (3,000/min), valid page views
  globally (3,000/min), valid one-click `POST`s a cap of their own (20,000/min), so neither flood refuses
  unsubscribes; the daily `unsubscribed` counter counts only new entries. Hard bounces (5.1.1, 5.1.2, 5.1.10, 5.2.1)
  are added for 12 months; admins remove one by address (`POST /api/admin/outbound/suppressions/remove`). The key's
  fingerprint is pinned (a changed key refuses the start unless `UNSUBSCRIBE_ROTATE=1`).
- **Trusted senders.** `users.trusted_sender` (admin, audited, rank rules; team accounts and tier pools: owner): for
  pool mail only, the outbound scan leaves out the bulk, campaign and new-account scores; content scores, holds and
  suspensions stay.

## 5g. Held mail, notices and statements of reasons (`internal/outbound/heldconsent.go`, `internal/notices`, docs/TEAM.md)

- **Held mail.** Moderators see traffic data and the automated result only (`GET /api/admin/outbound/spam/held/{id}`:
  sender, envelope sender, recipient count and domains, size, time, score and reasons; the held list and the queue
  carry no subject, held recipients show as `…@domain`). `outbound_spam` no longer stores a subject (outbound
  migration 0009 blanked old ones). A held user message asks its sender (`outbound_spam.consent`, `consent_until`
  = now + `consentHours`, default 72): `GET /api/outbound/held`, `POST /api/outbound/held/{id}/consent` (then
  `GET /api/admin/outbound/spam/held/{id}/content`: seven header fields, 1,000 characters, attachment names,
  recipients; audited `outbound.held_content_view` before it answers) or `…/withdraw` (deleted unsent, a sealed copy
  in Drafts, `{draftSaved}`). Reject waits for the answer or the deadline (409 `awaiting_sender`); approve any time.
  Held mail does not wait forever (`heldexpiry.go`, hourly with the queue maintenance): after `heldMaxDays`
  (spam setting, default 7, 1-90, env `UPLANCEMAIL_OUTBOUND_SPAM_HELD_MAX_DAYS`; never earlier than a day after the
  consent window) it is rejected by the system (`decided_by` 0, audit `outbound.held_expired`): recipients fail,
  DSN per `rejectDsn`, a `held_rejected` notice that says nobody released it in time (`Facts.ExpiredDays`), the blob
  is released (no longer counted in the queue bytes). Mail held only for `virus=scan-error` (score under the hold
  score) is scanned again each hour: clean mail is released (`outbound.held_rescan_released`), a result that is not
  clean replaces the stored one and the message stays held; one scanner error ends the round.
- **Notices** (`internal/notices`). `notices.Add(ctx, tx, Notice{UserID, Kind, Ref, Facts, MailTo, MailRecovery})` inside
  the deciding transaction renders the text in the account's language (no message content) into `notices_items`; a
  worker (woken by `notices.added`) queues the mailbox copy (KindSystem, null sender, Reply-To the support address,
  source `notice`) to the account, to `MailTo` (an alias: hidden like any alias mail) and, with `MailRecovery`, to the
  confirmed recovery address. Kinds: `held`, `held_rejected`, `sending_suspended`, `alias_blocked` (replaces the
  old alias notice), `account_suspended` (admin `PATCH /api/admin/users/{id}` `{status: "suspended", statusReason,
  automatedDetection}`). Clause ids and the terms version: `internal/legal/terms` = `web/src/features/legal/terms.ts`
  (mail-check keeps them equal).
- **Terms acceptance.** Sign-up sends `termsVersion` (the config's); a different version is refused, the accepted one
  is stored with the account in the same transaction (core migration 0014 `user_terms`, `Tx.RecordTermsAcceptance`,
  `Store.LatestTermsAcceptance`) and shown on the admin user page.

## 5f. Paid plans (`internal/billing`, docs/BILLING.md)

- **Plans are tiers.** `UPLANCEMAIL_BILLING_PLANS` maps tier names to Stripe products
  (default `business=uplance_business;business_pro=uplance_business_pro`; core migration 0013 seeds both tiers); prices are
  found by lookup key (`uplance_<plan>_monthly|yearly`), cached 10 minutes. Off (404 `billing_not_configured`, the pricing API
  lists only the free plan) until key, publishable key, webhook secret and payment host are set. Stripe Tax is off (§ 19 UStG).
- **Payment origin** (`pay.go`). Stripe.js never runs in the mail app: `UPLANCEMAIL_PAY_HOST` (pay.uplance.email) is a
  host of its own, claimed with `httpapi.Server.HandleHost` (the app is not reachable there; ACME challenges pass;
  the name joins the ACME certificate through `tlsprov.ExtraNames`), with Stripe's CSP for embedded Checkout and only
  `payweb/` pages. The mail app hands out single-use pay links (`POST /api/billing/pay-link`, SHA-256 in
  `billing_pay_tokens`, 15 min, bound to account, purpose, lookup key); `POST /api/pay/session` (own Origin only)
  consumes one and creates an embedded Checkout Session (`ui_mode embedded_page`; subscription or setup mode, flexible
  billing mode, customer reused, opaque `client_reference_id`, no `payment_method_types`, no `automatic_tax`). The
  session cookie is host-only and the cross-origin check refuses the same-site pay origin on the mail API.
- **Management** (`manage.go`): preview (`invoices/create_preview`), upgrade now (`always_invoice`,
  `pending_if_incomplete`), downgrade at the period end (subscription schedule), cancel/resume, invoices, payment
  method, billing details — all through Stripe's API, nothing of it stored. The Customer Portal is off unless
  `UPLANCEMAIL_STRIPE_PORTAL_CONFIG` is set. Nothing of the account (number, address, recovery e-mail, name) goes to
  Stripe; we keep Stripe's ids and the subscription state only.
- **Webhook** `POST /api/stripe/webhook` (raw route: no session, no CSRF): signature + 5-minute tolerance, livemode
  must match the key, idempotent by event id (`billing_events`, 30 days). Events resolve through customer ids; the
  state is re-read from Stripe (all subscriptions of the customer), so order does not matter. active/trialing/
  past_due → the plan's tier; anything else → the default tier at once (`tx.SetUserTier` with the tier's quota),
  audited `billing.tier` (actor `stripe`). A tier set by hand wins: the admin page ends billing's management
  (`billing.ManualTierChange`), a change elsewhere is detected (`applied_tier_id`); admins hand it back with
  `PUT /api/admin/users/{id}/billing`. Disputes, refunds and early fraud warnings are recorded (`billing_risks`)
  and raised as admin alerts (`billing.risk`; conflicts `billing.attention`), never acted on. A deleted account's
  subscriptions are cancelled by a worker (`billing_orphans`, filled by a trigger), its open checkouts expired and one
  completed after the deletion cancelled and refunded (`billing_orphan_sessions`). When a plan ends or loses bulk
  sending, the account's bulk grants (own pool, trusted flag, pool limits; also of its domains' mailboxes) are cleared
  (`store.Tx.ClearBulkSending`, audited `billing.bulk_cleared`).
- **Consumers** (docs/BILLING.md "Consumers"): purchases in Checkout Elements (`ui_mode elements`) with our own button  "Zahlungspflichtig abonnieren", order summary and a consent checkbox (`POST /api/pay/consent`, consent.go); yearly  plans continue monthly after a year (a schedule, yearly.go); the contract confirmation goes into the mailbox in the  transaction that gives the plan (contract.go); the public withdrawal function and cancellation button (`POST  /api/billing/withdrawal|cancellation`, same answer for every account, declarations.go; refund formula in withdrawal.go).

## 5h. Invite friends (`internal/referral`)

- **Link.** Every account can make a personal link `<PUBLIC_URL>/r/<code>` (8 characters, alphabet without
  0/O/1/I/L/U; `POST /api/referral/code` makes it or a new one, the old one stops working; 10 per hour, taken
  atomically). We never send invitations. `/r/:code` keeps the code in `sessionStorage` of the tab
  (`features/auth/referral.ts`) and goes to `/signup`, which says the code will be applied and sends
  `referralCode`; `accounts.signup` calls `referral.Attach` after the account is made. There is no public check of a
  code: an unknown one (or one of a suspended or blocked referrer) is ignored silently at the sign-up.
- **Reward.** Both accounts get bonus storage once the new one qualifies (`referral.referrer_bytes`,
  `referral.referred_bytes`, default 1 GiB each), the referrer at most `referral.referrer_cap_bytes` (10 GiB) in all.
  The bonus is `store.Tx.AddQuotaBonus` (core column `users.quota_bonus_bytes`, migration 0017). `quota_bytes` stays
  the effective quota; the base is `quota_bytes - quota_bonus_bytes`, and every writer keeps quota = base + bonus:
  `Tx.SetUserTier` sets the base to the tier's quota, an administrator's typed quota
  (`UserUpdate.QuotaBaseBytes`) sets the base, the domain pool (`UserUpdate.QuotaBytes`) moves it. Taking a bonus
  back never goes below the base nor below the account's current usage (the rest stays with the account).
- **Domain mailboxes** (an account on a user domain someone else owns, `internal/domains`) take no part: no code,
  never referred or credited (reason `domain_mailbox`). A domain owner's own bonus is part of their storage pool
  (`domains.poolOf` = tier quota + owner bonus).
- **Qualification** (worker, hourly): the new account is at least `referral.qualify_days` (14) old, active, the
  referrer active and not blocked, and the new account was used: a web sign-in or session activity at least a day
  after the sign-up (`users.last_login_at`, `sessions.last_seen_at`), or mail handed to the outbound queue on a UTC
  day that starts after the first 24 hours (`logs_daily.sent` of `internal/logs`: a count per day; a message moved
  or appended into Sent does not count). Nothing of the mail is read. Not qualified within qualify days + 90:
  refused. A qualified referral whose new account is suspended later is revoked (both bonuses taken back).
- **Self-referrals** without new data: refused at sign-up when the request carries a session of the referrer, when
  the recovery address is the referrer's (compared lower-case, without `+tag`, Gmail/Googlemail without dots), or
  beyond `referral.per_referrer_day` (10) referrals per referrer and 24 h (counted from the stored rows in the
  insert's transaction). The sign-up's captcha and per-network limit stay as they are; no address is stored.
- **Privacy and admin.** The referrer sees counts only. `GET /api/admin/users/{id}/referral` (staff, `SeeAccount`:
  own account or below one's rank) shows who invited the account, the counts and a list of its own invitations
  (status, dates, bonuses, whether the invited account is gone; not who it is). Administrators revoke a referral
  (`POST /api/admin/users/{id}/referral/revoke` for the account's own, `POST /api/admin/referrals/{id}/revoke` by id,
  also after the invited account was deleted; both need a rank above both ends) or block a referrer.
  Refused/revoked rows are deleted 90 days after the decision. `referral.enabled` = "0" turns it off (no new
  referrals, no qualification; revocation still runs).
## 5i. Booking pages (`internal/booking`)

- **What it is.** An account publishes `<PUBLIC_URL>/book/<slug>` (3 to 40 of `a-z0-9` and single inner hyphens;
  path words and service names are reserved, `ValidSlug`) with a title, description, duration (15/30/45/60/90
  minutes), weekly windows per weekday in an IANA time zone, buffers before and after, minimum notice, how far
  ahead, a cap per day, an optional location (shown only to people who booked, not on the page) and the calendars to
  check. Pages can be paused and deleted (deleting cancels upcoming bookings and mails the visitors). `/book/` is
  disallowed in robots.txt.
- **Slots** (`slots.go`, pure): every window yields starts every *duration* of wall-clock time from its start; a slot
  ends (in elapsed time) by the window's end. Wall-clock times a DST change skips give no slot, a repeated hour one.
  A slot is offered when it starts at least the notice after now and less than the horizon ahead, the slot widened
  by its buffers overlaps neither an uploaded busy time nor a confirmed booking of any of the owner's pages, and its
  local day (page zone) has fewer bookings of this page than the cap. The API answers UTC instants; the browser
  shows them in the visitor's zone. `POST .../book` repeats the check inside the write transaction (one writer: no
  double booking).
- **Zero-access.** Calendars are sealed (docs/E2EE.md "Booking pages"), so the server cannot check them. Per page
  the owner may switch on free/busy: their browser (`features/booking/freebusy.ts`) uploads only start and end of
  the busy times of the chosen calendars for the bookable window, clipped to the page's weekly hours plus buffers (`PUT /api/booking/pages/{id}/busy`, at most 5,000
  merged intervals, replaced each time; all-day events are left out), when the calendar or the booking settings
  open, after calendar changes and after unlocking. Off (default) or before the first upload, a page avoids only
  bookings. What a visitor types (name, address, note) is sealed to the owner's active key
  (`store.ActivePublicKey` → `SealBytes`, `booking_bookings.details`) before anything is written; the owner's
  browser opens it. The plaintext address is also kept in `booking_bookings.email` (with the visitor's language and
  zone) until the slot is over or cancelled, for the confirmation, reminder and cancellation mails
  (`worker.go`). Pages need an account key (`no_key`); a booking for an owner without one is refused.
- **Double opt-in.** `POST .../book` holds the slot for 30 minutes (`status = 'held'`, `hold_until`) and mails the
  visitor one message with fixed text: the time, the confirm link `<PUBLIC_URL>/book/confirm#<token>` and an
  opt-out link, nothing the owner or the visitor wrote. The owner's notice is made and sealed at that moment
  (`booking_bookings.notice`, an OpenPGP message to their key) but filed only on confirmation
  (`store.PrepareClientSealed` + `tx.AppendMessage`). Confirming makes it a booking: the page's title and location
  are frozen on the row, the visitor gets the confirmation (with `.ics` and the cancel link
  `<PUBLIC_URL>/book/cancel#<token>`; tokens live only in URL fragments, stored as SHA-256), and it counts for the
  caps. Unconfirmed holds expire (worker) and count only for the abuse limits.
- **Mail.** Notices to the owner carry an `.ics` (`METHOD:PUBLISH`; cancellations `METHOD:CANCEL`, same UID);
  what the visitor typed is marked as unchecked. Visitor mail (request, confirmation, a reminder 24 h before for
  bookings made more than 26 h ahead, cancellation) comes from `noreply@<system domain>` with a null envelope sender
  and fixed subjects, and is mail on behalf of the owner: outbound refuses it while the account is not active,
  suspended or flagged and scans it like the owner's own mail. Mail to confirmed visitors (`submit.SourceBooking`)
  charges the owner's sending limits and counts its bounces for the owner; the request mail
  (`submit.SourceBookingRequest`, to an unverified address) does neither: its bounces go to
  `outbound:booking:<user>`, and at `booking.bounce_pause` (5 in 24 h) the owner's pages take no requests until
  the count drops (`booking_paused`, worker; the owner gets an inbox notice and admins the alert `booking.paused`);
  the owner gets no failed/delayed events for it. Once a recipient is done (delivered, bounced, rejected,
  expired) it is masked to its domain in `outbound_rcpts`, in the remote error text, the delivery log, bus events
  and the process log. A refused request or confirmation is `503 booking_unavailable`; a refused reminder or
  cancellation mail is dropped (the cancellation stands). Title, description and location pass the spam checks
  when a page is saved (`Switch.ScanText`, 422 `content_refused`). The web app adds new bookings to the owner's
  calendar in one click with the booking's UID (`GET /api/booking/bookings?pending=1`, then `POST .../added`) and
  removes cancelled ones again (`?removable=1`, `POST .../removed`). An opted-out address gets 409 `opted_out`;
  `POST /api/public/booking/optin` with the opt-out token undoes it. Renaming a page counts as a page change.
- **Anti-abuse.** The sign-up's Turnstile check bound to the action `booking` (`accounts.HumanCheck`; production
  without a secret or captcha origin keeps booking closed), a honeypot field, memory limits per client network
  (`booking.client_per_hour`, 10), per owner (`booking.owner_per_hour`, 20) and in all (`booking.per_hour`, 200);
  per recipient address in `booking_rcpt_events` (`booking.rcpt_per_day`, 3; an HMAC of the address normalised like
  `referral.CanonicalAddress`, key in the setting `booking.mac_key`, rows pruned after 48 h); opt-outs in
  `booking_optout` (the HMAC; requests to such an address get the normal answer and nothing is stored or sent);
  confirmed bookings per page (`booking.page_per_day`, 20) and per owner (`booking.owner_per_day`, 50, rate events
  that survive deleted pages); page creations and deletions per account (`booking.page_changes_per_day`, 10). A
  deleted or renamed slug stays blocked for other accounts for 30 days (`booking_slug_holds`); the reserved list
  covers route words, service words and brand names. The public page shows a report link to `abuse@<system
  domain>`. Pages of accounts that are not active answer 404. No IP address is stored.
- **Plan limit.** `booking_tier_limits` (-1 = unlimited; `/admin/tiers`), tiers without a row the setting
  `booking.max_pages` (default 1); migration 0001 gives business 10 and business_pro unlimited
  (docs/BILLING.md). After a downgrade the newest pages beyond the limit stay but take no bookings (`overLimit`).
- **Retention.** Unconfirmed requests go after 30 minutes with everything they held. The visitor's address,
  language and zone go when the slot ends (at once on cancellation); a
  booking row (times, status, sealed details) 90 days after the slot; uploaded busy times a day after they
  ended. The owner's notices stay in their mailbox. Audit entries (`booking.page.*`, `booking.cancel`) name
  ids and slugs only.

## 5i. Several accounts in one browser (`internal/httpapi/accounts.go`, `web/src/api/account.ts`)

Up to five accounts can be signed in in one browser profile at once (`httpapi.MaxAccountSlots`), each in its own
**slot** 0–4, switched like Gmail's account switcher.

**Server.** One session cookie per slot: slot 0 is the cookie every browser had before (`__Host-um_session`,
`um_session` in development), slots 1–4 append `_<n>` (`__Host-um_session_1` …). Every cookie is HttpOnly,
SameSite=Lax and, with Secure cookies, `__Host-` (Secure, Path=/, no Domain). A request names the slot it acts as
in the header `X-Uplance-Account: <n>` (`httpapi.AccountHeader`) or, where no header can be set (EventSource,
download links, image sources), the query parameter `_acct=<n>` (`httpapi.AccountQuery`); without either it is slot
0, so clients that know nothing of slots (scripts, an older desktop app) work as before. Two values, a value outside
0–4 or a header and a query that disagree are a 400 `invalid_account`, never one of them. The router's auth wrapper
resolves **only the selected slot's cookie**: the user, the session, the CSRF token compared on unsafe methods, the
keyring and the password-change restriction all come from that session, and the answer carries
`X-Uplance-Account: <slot used>` so the web app can refuse an answer from another slot. Naming a slot never adds
rights: it picks among the cookies this browser already holds. A cross-site page can neither set the header nor read
an answer; its unsafe requests are refused by `CrossOriginProtection` and fail the CSRF check of whatever slot they
name (a CSRF token is per session, so one slot's token never passes for another). `httpapi.AccountSlot(ctx)` tells a
handler its slot (nobody needs it yet).

- **Sign-in** (password, second factor, passkey, setup, reset: everything through `startSession`) sets the cookie of
  the request's slot. A session that slot held before ends (its cookie is replaced). If another slot of the same
  browser already holds the same account, the new session is ended at once and the answer is 409
  `account_signed_in` whose header `X-Uplance-Account-Signed-In` names the slot that holds the account (the error body
  keeps its usual shape): the web app switches to that slot. So an account is in one slot at most.
- **Sign-out:** `POST /api/auth/logout` ends the selected slot's session only; `POST /api/auth/logout-all` ends
  every slot's session and deletes every slot cookie; a failure to end one session does not stop the others (every
  cookie goes, the failures are reported together). Neither needs a CSRF token (as before: cross-site posts are
  refused, the worst a forged one does is sign out).
- **Sign-in order:** the duplicate check (an account another slot holds, 409 `account_signed_in`) runs in
  `SignIn` and `MFASignIn` before the switch to v2, the unlock and a new key generation, so a refused duplicate
  never makes a key whose recovery key would go unseen.
- **Callbacks a third party redirects to** cannot name a slot (the Discord link): they remember the slot when they
  start and check that slot's session with `Server.SlotSession(r, slot)` (same rules as the router).
- **Account list:** `GET /api/auth/accounts` (Public) answers `{accounts: [{slot, id, email, displayName, unread,
  staff, passwordChangeRequired?, pushTag?}], max: 5}` for the slot cookies the request carries. It reads, never acts: the
  sessions are looked at with `auth.Service.Peek`, which does not slide their expiry, so polling the badges keeps
  no idle session alive; `unread` is the inbox's unread counter (metadata the server keeps anyway). A slot whose
  session is gone is left out and its cookie deleted.
- **Per account, unchanged:** session limits, "sign out other sessions"/revocation, password changes and resets
  (they end that account's sessions, the other slots stay), the session list in the settings and the admin panel,
  the audit log, push subscriptions (bound to the session that made them). Each slot is an ordinary session row.
- **Staff** while the request carries more than one slot cookie and names no slot (header or `_acct`): team routes
  (`Server.Staff`) answer 400 `account_not_selected`, and on every other route a staff account is an ordinary user
  (no administrator powers on User routes such as the diagnostics of any domain), never slot 0's staff by default.
  A staff account in a background slot therefore never acts: a page acts only as the slot it names, and every admin
  page says which account it acts as while others are signed in (`ActingAccount`, `features/admin/AdminFrame.tsx`).
- Tests: `internal/e2e/multiaccount_test.go` (selection, bad selections, CSRF per slot, sign-out one/all, a revoked
  slot, the list and that it does not touch sessions, duplicates and replacement, a duplicate that makes no key,
  team routes and staff powers without a named slot), `internal/discord` (a link from slot 1).

**Web app.** A page acts as **one slot for its whole life** (`api/account.ts`): the slot is chosen before the first
request and never changes in a running page; switching accounts loads the page again in the other slot. So nothing
one account's page holds in memory (keyring, decrypted mail and metadata caches, the search index, the mail and DAV
workers and their caches, React state) is ever there for another account: the page itself is the boundary, and no
in-memory structure has to be namespaced. The workers never talk to the API. What outlives a page:

- this tab's slot in `sessionStorage` (`uplance.account`: a reload stays in its account, two tabs can show two
  accounts), the slot used last in `localStorage` (`uplance.account.last`: a new tab, a `mailto:` link start there),
  and `?account=<n>.<nonce>` in a URL (the menu's "open in a new tab"): honoured once and only with a nonce the app
  put into `localStorage` (`uplance.account.open`, one minute) right before, so a link from elsewhere cannot choose
  the account, and never written as the browser's default; removed from the address bar at once;
- the reload key K per user id (`sessionStorage uplance.k.<userId>`, crypto/unlock.ts): signing one account out
  removes only its K (`forgetKeys(server, allAccounts)`), signing out of all removes every K. A page refuses key
  material of any user id but its session's (`fetchMaterial`), so another account's K in the same tab opens nothing
  there;
- device preferences that hold nothing of an account (theme, language, the reload-unlock option, the browser-wide
  "seen on sign-in v2" memory, which is meant to cover every account of the browser).

Every `api.*` call and `fetchAs` (the few raw fetches: raw messages, parts, DAV data, proxied images, uploads by
XHR) sends `X-Uplance-Account`; links and sources the browser fetches itself go through `withAccount(url)`, which
always names the slot (also 0, for team routes). An answer whose `X-Uplance-Account` names another slot is refused
(`ApiError "account_mismatch"`), also when refreshing a stale CSRF token, so a proxy or webview that drops the header
can never make a page act on, or show, another account.

- **Switching keeps accounts unlocked** through the reload rule: with "stay unlocked on reload" on (the default, per
  device), each account's K stays in the tab, its box on the server stays with its session, and switching back
  opens it without the password. With it off, switching is a reload like any other and asks for the password again;
  closing the tab ends all of it, as before.
- **Account menu** (`app/AccountMenu.tsx`): the person at the bottom of the sidebar (a button) opens a dialog with
  every account (address, unread badge), switch, open in a new tab, "Add account" (the normal sign-in page, with
  second factor and passkeys, in the lowest free slot; the others stay signed in), "Sign out of this account" (the
  page then goes to another signed-in account, else the sign-in page) and "Sign out of all accounts". The sidebar
  shows the other accounts' unread total. Unread counts are read every three minutes while the page is visible and
  other accounts are signed in, and when the menu opens.
- **Sign-in page**: while other accounts are signed in it says that they stay signed in, that the server can link
  accounts signed in on the same device, and leads back to each.
- **Compose from a link** (`?compose=1&to=…`, `mailto:` via the desktop app): with several accounts the message
  gets a "Send from account" choice (default: the page's account); another choice opens the same link in that
  account.
- **Push**: the browser has one push subscription. Adding an account leaves it with the account that turned it on;
  signing one account out unsubscribes that account on the server and keeps the browser's subscription while other
  accounts are signed in; signing out of all ends it. Every push names its account by an opaque tag (`acct`: HMAC-SHA256 of the user id under a key derived from the
  VAPID private key, 96 bits; `internal/notify accountTag`), which `GET /api/auth/accounts` gives each slot as
  `pushTag`. A click (`web/public/sw.js`) opens the page with `?for=<tag>`; the page (`followAccountTag`, session.tsx)
  goes to the slot holding that account, or to the sign-in page in a free slot (then the page) when this browser is
  not signed in to it. The tag is unguessable, so `?for=` from elsewhere selects nothing. The payload is encrypted for
  the browser (RFC 8291 aes128gcm), so the push service sees neither the tag nor anything else. A rotated
  subscription (`pushsubscriptionchange`) is registered again only for the account that owns it: the app keeps that
  account's push tag in Cache Storage (`uplance-push`), the worker finds its slot in `GET /api/auth/accounts` and
  names it (`X-Uplance-Account`, answer checked); unknown owner, nothing is registered.
- **Desktop app** (uplance-email/desktop, its docs/ARCHITECTURE.md): the same accounts. Its Rust jar keeps a cookie
  per slot, the proxy forwards `X-Uplance-Account`, `POST /api/auth/logout` forgets only the named slot's cookie and
  `logout-all` wipes the jar, and `sse_open` takes the page's slot (`/api/events?_acct=<n>`). The proxy reads the
  slot exactly as the server does (`jar.rs request_slot`): a request the server refuses (two values, out of range,
  header and query disagreeing) forgets no cookie. It has one window, so
  the menu has no "open in a new tab" and switching reloads the window. Notifications, `mailto:` links and the tray
  follow the **active** account (the one the window shows: only its event stream is open); the tray lock forgets
  every account's reload key.

## 6. Event bus

`store` publishes after every committed mutation: `message.added|updated|expunged`, `mailbox.created|renamed|deleted`
with `UserID`, `MailboxID`, `MessageID`, `UID`, `ModSeq`, `ThreadID`. `sub := a.Bus.Subscribe(userID, 64)`; read `sub.C`;
delivery never blocks the publisher, so when `sub.Overflowed()` is true resync from the store (`ChangedSince`,
`ExpungedSince`, `ListUIDs`); `sub.Close()` when done. Inside a transaction use `tx.Emit(ev)` — it is published only if
the transaction commits.

## 7. Frontend contract

- Several accounts (5i): a page acts as one account slot. Raw requests use `fetchAs` (never bare `fetch`), and every
  `/api/` URL the browser fetches by itself (a download `href`, an `<img src>`, `downloadUrl`) goes through
  `withAccount(url)`; otherwise the request acts as slot 0.
- Import from `@/api` only; never call `fetch` directly. `api.get/post/put/patch/delete<T>(path, body?)` sends
  credentials, JSON and the CSRF header and throws `ApiError {status, code, message, fields, retryAfter}`
  (`isApiError(e, "code")`, `errorMessage(e)`); `query({...})` builds query strings; `Page<T>`; `fetchAll`.
- Session: `useSession()` (`status`, `user`, `logout`, `refresh`, `adopt`), `useUser()`, guards `RequireAuth`,
  `RequireAdmin`, `RequireAnonymous`. Push: `useServerEvents(handler, ["message.added", ...])`.
- Each feature owns `web/src/features/<name>/` and exports its `RouteObject[]` from `routes.tsx`; `App.tsx` already
  spreads all five. Signed-in pages render inside `<AppPage title>` (`@/app/AppPage`), signed-out ones inside
  `AuthLayout`. Build pages from `@/components/ui` and `@/components/shell` (reference: `/ui`); no new styling system,
  no new npm dependencies without asking.
- **Language (German and English):** no UI text is hard-coded. A feature keeps its words in
  `features/<name>/i18n.ts` (`const en = {...} as const; const de: Translation<typeof en> = {...};
  export const { useT, t } = defineMessages(en, de)`, see `src/i18n/index.ts`); tsc fails when `de` misses or adds a
  key. Shared words (actions, folders, errors by API code, the shell) are in `src/i18n/common.ts`. Dates and numbers go
  through `t.date` / `t.number` / `t.bytes`, never `toLocaleString()`. The choice is the user preference
  `web.language` (`de`/`en`/`""` = automatic: this device's choice, else the browser's, else German), cached in
  localStorage; system mail from `internal/accounts` follows it (German when automatic).
- **Code splitting:** `routes.tsx` stays in the main bundle; its pages come from the group's `pages.ts` through
  `lazyGroup(() => import("./pages"))` (`src/app/lazy.tsx`), so every route group is one chunk loaded on first visit.
  Add a page by exporting it from `pages.ts`, not by importing it into `routes.tsx`.
- `npm run build` type-checks, builds `web/dist` and copies it to `internal/webui/dist`, which the binary embeds
  (`go build` works without it and then serves a placeholder page).
- **Licences page** (`features/licenses`, `/licenses` and `/lizenzen`): lists every third-party component we ship with
  its licence text. The web part is `licenses/web.json`, written by `vite build` itself (`web/scripts/licenses.ts`: the
  npm packages whose code really ends up in the main and worker bundles, plus the fonts and icons); nothing to run.
  The Go part is the checked-in `internal/legal/licenses_go.json` (server binary and davcore.wasm modules, the Go
  standard library, the vendored go-imap copy), served at `GET /api/legal/licenses`. After changing `go.mod` run
  `go run ./internal/legal/genlicenses` (or `go generate ./internal/legal`); `go test ./internal/legal` fails while
  the file is out of step with `go.mod`.

## 8. Running and testing

```powershell
./scripts/dev.ps1            # web build + go build, seeds uplance.test and test@uplance.test (admin), serves
./scripts/dev.ps1 -NoWeb     # skip the web build;  -Reset wipes .dev/data;  -SeedOnly does not serve
cd web; npm run dev          # Vite on :5173, proxies /api to :8025 (run the server alongside)
```

Dev ports (127.0.0.1): HTTP 8025, SMTP 2525, submission 2587, submissions 2465, IMAP 2143, IMAPS 2993, self-signed TLS,
data in `.dev/data`. Prod (`-env prod`): 8080 behind Traefik, 25/465/587/143/993 bound directly, `UPLANCEMAIL_HOSTNAME`
required, `tls-mode files|acme`. CLI: `uplancemail user add a@b [-admin]` (prints a setup link, docs/E2EE.md
"Account creation"), `user add a@b -password …` (an initial password, changed at the first sign-in), `user add …
-password-hash '$6$…'` (legacy import: stays on sign-in v1, upgrades to argon2id on first login), `domain add name
-signup-open`, `alias add addr target…`.

Tests: `go build ./... && go vet ./... && go test ./...` and, in `web/`, `npm run lint` (ESLint, `eslint.config.js`),
`npm test` (Vitest on jsdom, `src/**/*.test.ts`), `npm run build`, `node scripts/crypto-check.mjs` and
`node scripts/mail-check.mjs` must stay green; CI runs lint, test and build. Use `internal/apptest`:
`env := apptest.Start(t)` starts the real server (core + whatever your test binary links) on random ports with a temp
data dir; `env.Domain`, `env.User`, `env.Admin`, `env.Login(...)` (JSON client with cookie + CSRF, `.Events()` for SSE),
`env.SMTPSend`, `env.App.Addr(app.ListenIMAP)`. `internal/app/seams_test.go` shows every seam used with fakes;
`internal/e2e` runs the full binary's module set and must keep passing as features land. Never contact real mail
servers or DNS from tests.
