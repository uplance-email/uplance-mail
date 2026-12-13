# Paid plans: Stripe billing

How the paid plans work, how to set them up in Stripe (sandbox first, then
live), and drafts of the legal texts. Code: `internal/billing` (payment
origin: `pay.go` and `payweb/`; management: `manage.go`), the core
migration `0013_business_tiers.sql`, the CLI `uplancemail billing
setup-catalog`; web: `/preise` (`/pricing`), Settings → "Plan & Abrechnung"
(`/settings/plan`), the admin user page ("Abrechnung") and the Stripe box on
`/admin/tiers`; the payment pages on `https://pay.uplance.email`.

## Plans

| Plan | Price | Tier | Limits (editable on `/admin/tiers`) |
|---|---|---|---|
| Free | 0 € | the default tier (unchanged) | as today (seeded: 5 GiB, 3 own domains, 10 team mailboxes, 20 aliases, 100/h, 500/day, 50 per message), 1 booking page |
| Business | 25 €/month or 250 €/year | `business` | 100 GiB, 25 domains, 25 team mailboxes, 500 aliases, 500/h, 5,000/day, 100 per message, 10 booking pages |
| Business Pro | 69 €/month or 690 €/year | `business_pro` | 250 GiB, unlimited team mailboxes, unlimited booking pages, otherwise as Business; may be given a sending pool (docs/BULK.md) after the owner approves the customer |

Team mailboxes are the mailboxes an account may create on its own domains
(`domains_tier_limits`, domains migration 0007; tiers without a row get
10). They share the plan's storage: the price is per account, not per
user. Custom domains stay free for everyone.

Booking pages (`/book/<slug>`, internal/booking, ARCHITECTURE 5i) are
limited per tier in `booking_tier_limits` (booking migration 0001: business
10, business_pro unlimited, -1); tiers without a row use the instance
setting `booking.max_pages` (default 1). The field is "Booking pages" on
`/admin/tiers`, `maxBookingPages` in the plans API, and a line of the
pricing page's feature list (DE/EN) like the team mailboxes. After a
downgrade, pages beyond the new limit (the newest first) stay but take no
bookings until one is deleted. The confirmations to visitors count against
the owner's sending limits. Prices are final: the owner is a
Kleinunternehmer (§ 19 UStG), so no VAT is charged and **Stripe Tax stays
off** (no `automatic_tax`, no tax registrations). The prices'
`tax_behavior` is unspecified; Stripe lets it be set once later (inclusive,
to keep the amounts as gross prices) should Stripe Tax ever be switched on
(talk to a tax advisor first).

**Catalog** (the sandbox "Uplance Mail Sandbox" has it already; live gets
the same ids with `billing setup-catalog`): products `uplance_business` and
`uplance_business_pro` (type service, metadata `tier=<plan>`, statement
descriptor "UPLANCE MAIL"), each with a monthly and a yearly EUR price
under the lookup keys `uplance_business_monthly` (25.00),
`uplance_business_yearly` (250.00), `uplance_business_pro_monthly` (69.00),
`uplance_business_pro_yearly` (690.00), plus the two founding prices of
Business, `uplance_business_founding_monthly` (15.00) and
`uplance_business_founding_yearly` (150.00), see "Founding price". The server finds the prices by
lookup key (one call, cached 10 minutes; a product without our lookup keys
is listed by product instead), so no price id is configured anywhere. The
products' marketing features are not shown: the pricing page builds its
DE/EN feature lists from the live tier limits.

The tiers are found by name: the plan keys in `UPLANCEMAIL_BILLING_PLANS`
(default when unset: `business=uplance_business;business_pro=uplance_business_pro`)
are tier names, the values product ids. Editing a tier's limits is fine; renaming it breaks the
mapping (the Stripe box on `/admin/tiers` then lists a problem). Business
Pro's `send_pool` stays empty: the owner assigns a pool per customer on the
user page after approving bulk sending; being on the plan assigns nothing.

## How it works

- **Why a payment origin of its own.** Embedded Checkout runs Stripe.js in
  the page that shows it. The mail app's document holds the unlocked account
  keys and decrypted mail and keeps its strict CSP and Trusted Types, so
  **Stripe.js never runs in the mail app**. Payments happen on
  `https://pay.uplance.email` (`UPLANCEMAIL_PAY_HOST`), served by the same
  binary for that host only (`httpapi.Server.HandleHost`): a small page set
  (`internal/billing/payweb`: `/checkout`, `/done`, `pay.js`, `pay.css`,
  logo and fonts), no mail app code, no session, no keys. Its CSP is
  Stripe's list for Stripe.js and embedded Checkout (script `js.stripe.com`,
  frames `js.stripe.com`, `*.js.stripe.com`, `hooks.stripe.com`,
  `checkout.stripe.com`, Link; connect `api.stripe.com`), `frame-ancestors
  'none'`, HSTS; Stripe.js is loaded from `js.stripe.com/endive/stripe.js`,
  never self-hosted. Everything else on that host is a plain 404.
- **Isolation.** The mail app's session cookie is host-only (no `Domain`
  attribute), so the browser never sends it to the payment origin; and as
  `pay.uplance.email` is the *same site* as `uplance.email` (SameSite
  does not separate them), every state-changing mail API request from that
  origin is refused by the cross-origin check (403 `cross_origin`). With
  Secure cookies (production and the onion service, which Tor Browser treats
  as a secure context) the cookie is `__Host-um_session`: browsers accept a
  cookie of that name only from the host itself (Secure, `Path=/`, no
  `Domain`), so script on a sibling host cannot plant one ("cookie
  tossing"); a cookie of the old name `um_session` is ignored and deleted,
  so **everyone signs in once after this release** (the safe choice: a
  server cannot tell an old cookie from a planted one). The payment pages
  also show whose account a link is for (`a…@example.com`) and ask to check
  it before paying. Tests: `TestOriginIsolation`, `TestHostOnlySessionCookie`,
  `TestPayHostRoutingAndCSP`.
- **Buying.** "Upgrade" in the mail app → `POST /api/billing/pay-link
  {purpose: "checkout", plan, interval}` → a single-use token (random,
  only its SHA-256 stored, 15 minutes, bound to the account, the purpose
  and the price's lookup key) → top-level navigation to
  `https://pay.uplance.email/checkout?t=<token>&lang=de`. The page removes
  the token from the address bar and calls `POST /api/pay/session {token}`
  (payment origin only, its own `Origin` required); the token is consumed
  and the server creates a Checkout Session (`ui_mode
  elements`, Checkout Elements, see "Consumers"; mode `subscription`, flexible billing mode, the customer
  reused, `client_reference_id` = an opaque row token, promotion codes only
  with `UPLANCEMAIL_BILLING_PROMOTION_CODES=1` (off by default: a 100 %
  code gives the plan without any payment),
  required billing address, `integration_identifier`,
  no `payment_method_types`, no `automatic_tax`, `return_url`
  `https://pay.uplance.email/done?session_id={CHECKOUT_SESSION_ID}`) and
  returns its `client_secret` with the order summary; the page mounts
  Stripe's fields (`initCheckoutElementsSdk`) and confirms with our button. `/done` shows the outcome read
  through our server (`GET /api/pay/status`, only for our own sessions) and
  links back to `/settings/plan?checkout=success`, which polls `GET
  /api/billing` until the webhook recorded the subscription. **The plan is
  given by the webhook only**, never by a return URL.
- **Payment method change.** `POST /api/billing/pay-link {purpose:
  "payment_method"}` → the same page with a setup-mode embedded Checkout
  (currency EUR, the customer); on `checkout.session.completed` (mode
  setup) the new method becomes the default of the customer and of its
  running subscriptions.
- **Managing (mail app, no Customer Portal).** Plan, interval, price,
  status, renewal or end date and a scheduled change come from `GET
  /api/billing`; the payment method (brand, last four, expiry), invoices
  (number, date, amount, status, Stripe's hosted page and PDF) and the
  billing details (name, company, e-mail for invoices, address, VAT id) are
  read from Stripe when the page asks and never stored. Plan changes:
  `POST /api/billing/preview` shows the cost first; upgrades (higher plan,
  or monthly → yearly) apply at once with prorations
  (`proration_behavior=always_invoice`) and only once paid
  (`payment_behavior=pending_if_incomplete`: an unpaid upgrade shows as
  pending); downgrades and shorter intervals are scheduled for the period
  end with a subscription schedule (released after one period). Cancel at
  the period end and resume (`POST /api/billing/cancel|resume`; a scheduled
  change is dropped first). Billing details are sent straight to the Stripe
  customer (`PUT /api/billing/customer`; Stripe checks VAT ids). The Stripe
  Customer Portal stays off (`POST /api/billing/portal` answers 404) unless
  `UPLANCEMAIL_STRIPE_PORTAL_CONFIG` names a configuration. The owner can
  still change everything in the Stripe Dashboard; the webhook keeps us in
  step.
- **What we send to Stripe:** the price, our return URL and an opaque
  random token as `client_reference_id`; for a returning customer the
  Stripe customer id; billing details only when the customer types them in
  our settings page (then straight to Stripe). **Never** the account
  number, the address, the recovery e-mail or the display name, no
  metadata.
- **What we keep** (`billing_*` tables): the Stripe customer id, per
  subscription its id, status, product, price, amount, interval, period end,
  the cancellation flags and a scheduled change; the pay link hashes (15
  minutes, pruned after a day) and checkout rows (7 days); the ids of
  handled webhook events (30 days); disputes, refunds and early fraud
  warnings with Stripe's id, amount and reason (2 years, bookkeeping; the
  account link is dropped when the account is deleted). No card data, no
  billing name or address ever stays on our server.
- **Webhook** (`POST /api/stripe/webhook`): the raw body is verified with
  the endpoint's signing secret (signed timestamp at most 5 minutes old),
  test events are refused with a live key and the other way round, and an
  event id already handled is acknowledged and ignored. A failure answers
  503, so Stripe delivers again. Events are mapped through Stripe's ids
  (customer → account; the first time through the Checkout Session's
  `client_reference_id`), never through metadata, and the subscription state
  is always **read again from Stripe** (all subscriptions of the customer),
  so late, repeated or out-of-order events do not matter. A dispute, refund
  or early fraud warning is audited and reported to the admins once per
  Stripe object; a retried or repeated event about it only says so again
  when its amount or reason changed (a further partial refund).
- **Deleted accounts.** Deleting an account (any way: self-service, the
  admin page, a domain admin deleting a mailbox; all go through
  `store.DeleteUser`, and database triggers catch every path) queues its
  Stripe customer; a worker cancels its running subscriptions at once and
  tells the admins (refunding unused time is the owner's decision). Its
  open Checkout Sessions are queued too and expired; one completed in the
  meantime (or whose `checkout.session.completed` arrives after the
  deletion and is ours: our integration identifier and reference shape) has
  its subscription cancelled at once and its first payment **refunded**,
  because the customer never had the plan; the admins are told
  (`billing.abandoned`).

### Tier switching

| Subscription status | Tier |
|---|---|
| `active`, `trialing` | the plan's tier (its quota is applied) |
| `past_due` | the plan's tier stays while Stripe retries the payment |
| `unpaid`, `canceled`, `incomplete_expired`, `paused`, `incomplete` | the default tier at once (its quota is applied) |

When the plan ends or changes to one without bulk sending (Business Pro →
Business or Free), the bulk sending grants an administrator gave the
account go with it: its own sending pool, the trusted-sender flag and pool
limits, also on the mailboxes of its customer domains (audit
`billing.bulk_cleared`, actor `stripe`, counts only; an admin alert). Grant
them again on the user page if that is right.

"Its quota is applied" means the tier's quota plus the account's bonus
storage (`users.quota_bonus_bytes`, core migration 0017; today only the
referral program grants it, docs/ARCHITECTURE.md 5h): the bonus survives
every plan change. A tier without a quota stays unlimited. A quota an
administrator types on the user page is the base: the bonus stays on top
(the edit dialog shows the base). Taking a bonus back never goes below the
base nor below what the account uses. A domain owner's bonus is part of the
storage they share with their domain mailboxes.

Nothing is deleted on the way down. An account over its new quota behaves
like any account over quota today (no new mail until there is room;
sending, reading and deleting keep working). A checkout that completes with
a delayed payment method ("unpaid") links the customer but gives the plan
only when the payment succeeds (`checkout.session.async_payment_succeeded`
or the subscription turning `active`). With several subscriptions (should
not happen: a second checkout is refused with 409 `already_subscribed`, and
an older open checkout is expired when a new one starts) the highest plan
that entitles wins.

### Precedence: billing vs. a tier set by hand

- An account is **managed** by billing when its customer is linked while it
  is on the default tier or on a plan's tier. An account on a tier somebody
  chose by hand (a partner tier, the team) is linked **unmanaged**: its tier
  stays, the admins are told. Give a free-of-charge ("comped") account a tier
  of its own (e.g. `business_comp`), not `business`: an account on a plan's
  tier counts as managed, so a later subscription that ends would take the
  comped plan away.
- **A person always wins.** Changing the plan on the admin user page ends the
  management at once (audit `billing.unmanaged`, reason `admin`). A change
  made elsewhere (the CLI, the database) is noticed at the next event (reason
  `manual_change`), because billing remembers which tier it set last.
- While unmanaged, billing never touches the tier. When the subscription
  would want another tier, that is recorded once per wanted tier
  (`billing.tier_skipped`) and the admins get a "Billing needs a look" alert.
- An admin hands the tier back with "Tarif über Stripe-Abo steuern" on the
  user page (`PUT /api/admin/users/{id}/billing {managed: true}`, audit
  `billing.managed`): the subscription is read from Stripe and applied at
  once.
- Every tier change by billing is audited as `billing.tier` with actor
  `stripe` (from, to, status).

### Custom plans

Customers who need more than Business Pro (storage, team mailboxes, own
domains, aliases, booking pages, sending limits, recipients per message) or
their own terms get a plan by agreement. Nothing in the self-service
checkout changes for that; it uses the tiers and the precedence rules above.

**Where customers find it.** The pricing page (`/preise`, `/pricing`) shows
a "Individuell / Custom" block after the plan cards (anchor `#custom`, price
"Auf Anfrage / On request") with "Termin buchen / Book a call" and "Schreib
uns / Email us" (subject "Individueller Plan / Custom plan"; signed in, the
app's compose window, else a `mailto:` link). The same two actions appear as
one short line ("Brauchst du mehr? Wir finden einen Plan, der passt.") where
a limit is reached in the app: storage at 80 % or more (Settings → Profile),
the own-domain, team-mailbox and domain-alias limits (Domains), the
hide-my-email alias limit, the booking-page limit (409 `page_limit`), a
message stopped by the sending limit (429 `send_limit` in compose), and on
Settings → Plan & billing for Business Pro customers. The own-domain guide
and the comparison mention "custom plans on request". The web code is
`web/src/features/pricing/CustomPlan.tsx`.

**Settings** (admin: `/admin/tiers` → "Individuelle Pläne"; CLI:
`uplancemail setting set <key> <value>`; public, read-only: `sales` in
`GET /api/billing/plans`, also while billing is off):

| Key | Value | Default (empty) |
|---|---|---|
| `sales.booking_url` | an `https://` URL (at most 500 characters), e.g. the owner's own booking page | no "Book a call" button |
| `sales.email` | an address | `sales@<web domain>` if that address (an account or alias) exists, else `support@<web domain>` (the platform domain of the web app's host, as for system mail) |

With neither a booking page nor an address, the in-app line links to
`/preise#custom`. The booking slugs `beratung`, `sales`, `consultation` and
`termin` are deliberately not reserved (`internal/booking/pages.go`), so
the owner's account can publish its own booking page under one of them, e.g.
`https://<web domain>/book/beratung`, and set it as `sales.booking_url`.
The first account to take a slug has it: create the page before
announcing it. It can also be made from the server, with the same checks
as on the web: `uplancemail booking page add <owner-email> -slug beratung
-title "..."` (`uplancemail booking page add -h` lists the flags).

**Serving a custom customer.**

1. **Tier.** On `/admin/tiers` create a tier with the agreed limits (storage,
   sending per hour/day, recipients per message, own domains, team
   mailboxes, aliases, hide-my-email aliases, booking pages; −1 =
   unlimited, storage 0 = unlimited) and, for approved bulk sending, a
   sending pool (owner only, docs/BULK.md). Give it a name of its own
   (e.g. `custom_acme`), never a plan key (`business`, `business_pro`):
   billing treats an account on a plan's tier as one it manages.
2. **Assign it.** On the account's admin user page choose the tier (with
   "apply the tier's quota"). No subscription is needed: an account without
   a Stripe customer simply keeps the tier. If the account has a Stripe
   customer, choosing the tier by hand ends billing's management at once
   (`billing.unmanaged`, reason `admin`), so no later subscription event
   undoes it; an account linked to Stripe later while on the custom tier is
   linked unmanaged (reason `custom_tier`). Leave "Tarif über Stripe-Abo
   steuern" off for such accounts: switching it on hands the tier back to
   the subscription.
3. **Bill it**, either way:
   - **Stripe invoice (manual):** in the Stripe Dashboard create the
     customer (or use the existing one) and send an invoice, one-off or
     recurring (Billing → Invoices / Subscriptions with "Email invoice").
     Uplance Mail does not read these invoices; the tier stays as set.
   - **Custom Stripe price:** a subscription on a price of its own (not one
     of the plans' lookup keys) is not a plan here. For a managed account it
     would mean "no plan" (the default tier), which is why step 2 comes
     first: unmanaged, the subscription is only recorded
     (`billing.tier_skipped`, one "Billing needs a look" alert per wanted
     tier) and the custom tier stays. The customer sees the subscription and
     its invoices under Plan & billing.
4. **Ending it:** choose the default tier (or a plan's tier) on the user
   page and end the Stripe invoice/subscription; switch "Tarif über
   Stripe-Abo steuern" on only if the customer moves to a listed plan.

The terms (section 12 (1)) say that individual plans can be agreed
separately; put what was agreed (limits, price, term, notice) in the offer
or invoice the customer accepts.

### Who sees what (docs/TEAM.md)

The billing panel on the user page (`GET /api/admin/users/{id}/billing`) is
for the whole team, following the rank rule: one's own account and accounts
below one's rank (support sees customers only). The managed switch is for
administrators (accounts below them and their own); the Stripe box on
`/admin/tiers` (`GET /api/admin/billing`) for administrators only. Stripe
risk events (`billing.risk`) and conflicts (`billing.attention`) are admin
alerts (admin notification settings: in-app, e-mail,
push; on by default).

## Setup (sandbox first)

Do everything in a **sandbox** (Dashboard → account menu → Sandboxes → Create)
first, with a local or staging server, then repeat it in live mode.

### 1. API keys (restricted)

Dashboard → Developers → API keys → **Create restricted key**, name
`uplancemail-server`. Permissions (everything else: None):

| Resource | Permission | Used for |
|---|---|---|
| Checkout Sessions | Write | create the embedded sessions (purchase, setup mode), expire an older open one, read and list sessions |
| Subscriptions | Write | read the state on every event; upgrade, cancel at period end, resume, default payment method; cancel the subscriptions of a deleted account |
| Subscription schedules | Write | downgrades and shorter intervals at the period end |
| Invoices | Write | the proration preview (`POST /v1/invoices/create_preview` is a write call), the invoice list, dispute/refund → invoice → subscription (also "Invoice payments: Read" if the Dashboard lists it separately) |
| Customers | Write | billing details, the default payment method |
| Tax IDs (customer tax ids) | Write | the VAT id in the billing details |
| Setup Intents | Read | the payment method of a completed setup session |
| Payment Methods | Read | brand and last four digits for the settings page |
| Prices | Read | the prices (by lookup key, cached 10 minutes) |
| Products | Read | (prices of a product without our lookup keys; whether the support product exists) |
| Charges | Read | disputes and early fraud warnings → customer |
| Refunds | Write | refund the first payment of a checkout completed after its account was deleted |
| Customer portal | None | only with `UPLANCEMAIL_STRIPE_PORTAL_CONFIG` set: Write |

The publishable key (`pk_…`, Developers → API keys) is public and goes to
`UPLANCEMAIL_STRIPE_PUBLISHABLE_KEY`; the payment pages hand it to
Stripe.js.

Then test the whole flow in the sandbox and check the key's request log
(API keys → ⋯ → View request logs) for `403` answers; add only what fails.
Restrict the live key to the server's address (key → ⋯ → Manage IP
restrictions → the mail server's address). Keep the key in the
server's secret store / environment only, never in the repository.

For the catalog setup create a second, temporary restricted key
`uplancemail-setup` with **Products: Write** and **Prices: Write**; delete it
after the run.

### 2. Products and prices

On a machine that has the binary (it does not need the server's data):

```sh
UPLANCEMAIL_STRIPE_SETUP_KEY=rk_test_… uplancemail billing setup-catalog
```

It creates, if missing, the products `uplance_business` ("Uplance Mail
Business") and `uplance_business_pro` ("Uplance Mail Business Pro"; type
service, metadata `tier`, statement descriptor "UPLANCE MAIL") and the four
EUR prices with the lookup keys above plus the two founding prices of
Business, and prints the plans line (the same
as the default, so setting it is optional):

```sh
UPLANCEMAIL_BILLING_PLANS='business=uplance_business;business_pro=uplance_business_pro'
```

It is idempotent (products by id, prices by lookup key, matched by product,
amount, currency and interval): against a complete catalog it reports nine
times "exists" (the two plan products, six prices and the support
product) and writes nothing; against a
catalog from before v1.14.0 it creates only the two founding prices. The
owner runs it once in live mode after deploying v1.14.0.
The products' marketing features are not set by it (add them in the
Dashboard if wanted). If a price with our lookup key has another amount, it stops;
`-replace-prices` makes a new price and moves the lookup key to it (existing
subscriptions keep their old price until changed in the portal or the
Dashboard). The same product ids work in the sandbox and live, so the env
line is the same. (Creating them by hand in the Dashboard also works: one
product per plan, a monthly and a yearly recurring EUR price each; then put
the product ids into `UPLANCEMAIL_BILLING_PLANS`.) It also makes the
product of voluntary support payments, `uplance_support` (or
`UPLANCEMAIL_BILLING_SUPPORT_PRODUCT`; no prices, see "Voluntary support").
Why a CLI: reproducible
in sandbox and live, the lookup keys are set, and nobody types prices twice.

### 3. Webhook endpoint

Dashboard → Developers → Webhooks → **Add destination** → "Your account",
**API version `2026-11-18.endive`** (the version the server's SDK, stripe-go
v87.2.0, is pinned to; events of another version are still accepted, because
only ids are read from them and the state is read again with the pinned
version, but the log warns once per version: align it), endpoint URL

```
https://uplance.email/api/stripe/webhook
```

(until 2026-11-28 `https://mail.uplance.cloud/api/stripe/webhook`; `/api` is not
redirected on the old host, so both reach the server with the same signing secret)

and exactly these events:

```
checkout.session.completed
checkout.session.async_payment_succeeded
customer.subscription.created
customer.subscription.updated
customer.subscription.deleted
invoice.paid
invoice.payment_failed
charge.dispute.created
charge.refunded
radar.early_fraud_warning.created
checkout.session.expired
credit_note.created
charge.dispute.closed
```

The last three are new in v1.14.0 (founding places, paid referrals): add
them to an existing endpoint under Workbench → Webhooks → the endpoint →
"Update details" → events.

Copy the **signing secret** (`whsec_…`).

**Local end-to-end test** (sandbox key only, never live): the mail app and
the payment pages need two different origins on the same port, e.g.
`http://127.0.0.1:8025` (mail app) and `http://localhost:8025` (payment
pages; Stripe.js accepts plain http on localhost in test mode). Run the dev
server with

```sh
UPLANCEMAIL_PUBLIC_URL=http://127.0.0.1:8025          # the mail app (the way back from the payment pages)
UPLANCEMAIL_PAY_HOST=localhost:8025                   # the payment origin (must differ from the mail app's host)
UPLANCEMAIL_STRIPE_API_KEY=rk_test_…                  # the sandbox's restricted key
UPLANCEMAIL_STRIPE_PUBLISHABLE_KEY=pk_test_…          # the sandbox's publishable key
UPLANCEMAIL_STRIPE_WEBHOOK_SECRET=whsec_…             # printed by stripe listen (below)
```

and open the mail app at `http://127.0.0.1:8025` (not localhost).

and forward the sandbox's events with the Stripe CLI (signed in to the
sandbox with `stripe login`):

```sh
stripe listen --forward-to http://127.0.0.1:8025/api/stripe/webhook \
  --events checkout.session.completed,checkout.session.async_payment_succeeded,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted,invoice.paid,invoice.payment_failed,charge.dispute.created,charge.refunded,radar.early_fraud_warning.created,checkout.session.expired,credit_note.created,charge.dispute.closed
```

`stripe listen` prints its own `whsec_…` (start it first, then the server).
The dev server is not in offline mode, takes plain http, and the webhook
route needs no session or CSRF token. Do not set `UPLANCEMAIL_OFFLINE=1`:
billing stays off in offline mode.

### 4. Server environment

DNS first: `pay.uplance.email` A (and AAAA, if the host has IPv6) → the
mail host's address, like `uplance.email`. With
native HTTPS and ACME (deploy/ramos) the server adds `pay.uplance.email`
to its certificate by itself (`tlsprov.ExtraNames`; if the order with the
new name fails, the certificate is renewed without it and the name is tried
again a day later; HTTP-01 challenges for that host reach the app). Behind
a reverse proxy, route `Host(pay.uplance.email)` to the same backend and
give it a certificate there.

```sh
UPLANCEMAIL_STRIPE_API_KEY=rk_live_…                 # rk_test_… in the sandbox
UPLANCEMAIL_STRIPE_PUBLISHABLE_KEY=pk_live_…         # pk_test_… in the sandbox (same mode as the key)
UPLANCEMAIL_STRIPE_WEBHOOK_SECRET=whsec_…
UPLANCEMAIL_PAY_HOST=pay.uplance.email               # never the mail app's own host (refused)
# optional (these are the defaults):
# UPLANCEMAIL_BILLING_PLANS='business=uplance_business;business_pro=uplance_business_pro'
# UPLANCEMAIL_STRIPE_PORTAL_CONFIG=bpc_…   # turns Stripe's Customer Portal on (off by default)
# UPLANCEMAIL_BILLING_PROMOTION_CODES=1   # Checkout takes promotion codes; a 100 % code grants the plan unpaid
# UPLANCEMAIL_BILLING_SUPPORT_PRODUCT=uplance_support   # product of voluntary support payments ("Voluntary support")
```

`UPLANCEMAIL_PUBLIC_URL` must be set (it is in production). Restart.
Without the key, the publishable key, the webhook secret and the payment
host billing is off: the pricing page shows the free plan and "bald
verfügbar", every other billing route answers 404 `billing_not_configured`.
Check `/admin/tiers` → Stripe: configured, mode, payment origin, prices, no
problems; open `https://pay.uplance.email/checkout` (it says the link is
invalid: that is right without a token) and `https://pay.uplance.email/`
(a plain 404).

### 5. Dashboard settings

- **Settings → Business → Public details:** business name, support e-mail,
  links to the privacy policy (`https://uplance.email/datenschutz`) and
  terms (`https://uplance.email/nutzungsbedingungen`).
- **Settings → Billing → Invoices:** default footer (also on receipts):
  "Gemäß § 19 UStG wird keine Umsatzsteuer berechnet." (EN, if you add an
  English template: "No VAT is charged under the small business scheme,
  § 19 UStG."). Add the address and tax number (Steuernummer) the invoice
  must show (§ 14 UStG); set an invoice number prefix.
- **Tax (Dashboard → Tax → Settings):** no tax is collected (§ 19 UStG):
  add **no registrations**, the server never sends `automatic_tax`. Do set
  the **head office address** and a **preset product tax code** (the
  category of the plans, chosen by the owner, e.g. a SaaS or "electronically
  supplied services" category): with both, Stripe's threshold monitoring
  (Tax → Registrations / "Monitoring") watches the turnover per country for
  free and warns before a registration threshold is reached. Choose the code
  from the guide https://docs.stripe.com/tax/tax-codes (list via the Tax
  Codes API, https://docs.stripe.com/api/tax_codes); the code is set in the
  Dashboard, not in our code.
- **Managed Payments (Stripe as merchant of record):** newer accounts have
  it on by default; it does not fit § 19 UStG (we are the seller) and
  refuses our products without a tax code and setup mode. The server turns
  it off on every Checkout Session (`managed_payments[enabled]=false`); the
  account default (Settings → Managed Payments) may be switched off too.
- **Settings → Checkout and Payment Links / Payment methods:** the methods
  Checkout offers (cards, Apple Pay/Google Pay, Link; SEPA Direct Debit or
  PayPal if wanted). Embedded Checkout needs no domain registration; Apple
  Pay in an embedded page on our own domain may ask to register
  `pay.uplance.email` under Settings → Payment method domains.
- **Customer portal: not needed** (the mail app manages subscriptions). The
  sandbox's default configuration `bpc_1UgX3P54zQdnmkbocUDiwygj` may stay;
  it is only used with `UPLANCEMAIL_STRIPE_PORTAL_CONFIG`. If it is ever
  turned on, configure it like this: cancel at the end of the billing period with reasons;
  switch plans between the four prices with prorations, downgrades and
  shorter intervals scheduled for the period end; update payment method,
  address, e-mail, name and tax id; invoice history; privacy and terms
  links. The server then passes `return_url` = `<PUBLIC_URL>/settings/plan`
  and the configuration named in `UPLANCEMAIL_STRIPE_PORTAL_CONFIG`.
- **Revenue recovery (Settings → Billing → Revenue recovery / Subscriptions
  and emails):**
  - **Smart Retries** on, e.g. up to 4 retries within 2 weeks. While Stripe
    retries, the subscription is `past_due` and the customer keeps the plan.
  - **After all retries fail:** "Cancel the subscription" (recommended: the
    customer can subscribe again any time, nothing open is left) or "Mark
    the subscription as unpaid" (keeps the subscription for a later
    payment). Both put the account back on the free tier at once
    (`canceled` and `unpaid` do not entitle).
  - **Customer e-mails:** failed payments (with a link to update the payment
    method), upcoming renewals for yearly plans, expiring cards, finalized
    invoices and receipts; 3D Secure reminders. **"Successful payments"
    must be on** (Settings → Customer emails): the receipt of a voluntary
    support payment comes only from there (the done page promises it).
  - **Automatic card updates** (card account updater): on, so renewed or
    replaced cards keep working.
  - Subscriptions are created in **flexible billing mode** (the server asks
    for it at checkout), Stripe's current model for prorations.
- **Settings → Payment methods:** cards, Apple Pay/Google Pay, and if wanted
  SEPA Direct Debit, PayPal (delayed methods are handled: the plan starts
  when the payment succeeds).
- **Settings → Branding:** logo, colours (Checkout, portal, invoices).
- **Radar:** keep the default rules; block cards with an early fraud warning.
- **Team & security:** two-factor sign-in with passkeys or an authenticator
  app for everyone with Dashboard access.

## Testing in the sandbox

Any future expiry date, any CVC, any postcode.

| Card / IBAN | What happens |
|---|---|
| `4242 4242 4242 4242` | ✓ success |
| `4000 0027 6000 0016` | ✓ success, German card |
| `4000 0027 6000 3184` | ⚠ always asks for 3D Secure |
| `4000 0000 0000 0341` | the card is saved, every charge fails: use with a test clock for a failed renewal |
| `4000 0000 0000 0259` | ✓ payment, then a dispute (fraudulent) at once |
| `4061 2199 4639 3810` | ✓ payment, dispute (fraudulent) a bit later (asynchronous) |
| `4000 0000 0000 5423` | ✓ payment, then an early fraud warning |
| SEPA `DE89370400440532013000` | ✓ succeeds (processing → succeeded) |
| SEPA `DE08370400440532013003` | ✓ succeeds after about 3 minutes (shows the "unpaid" checkout path) |
| SEPA `DE62370400440532013001` | ✗ fails |

Walk through: buy Business monthly with 4242 → the settings page confirms
within seconds, `/admin/users/<id>` shows the subscription, the tier is
`business` (100 GiB). In "Plan & Abrechnung" switch to Business Pro yearly
(the preview shows the prorated amount) → tier `business_pro`; switch back
to Business monthly → "ab <date>" (scheduled); cancel at period end → the
date shows; resume; change the payment method (another test card on the
payment page) → the new last four digits show; edit the billing details
and the VAT id (`DE123456789` is accepted in test mode); in the Dashboard
cancel immediately → back to free. With `4000 0000 0000 0341` and a **test
clock** (Billing → Test clocks: create a customer on a clock, subscribe,
advance one month) → `past_due` keeps the plan, after the last retry → free.
0259 / 5423 → an admin alert "Payment risk", nothing changes automatically.
Full list: https://docs.stripe.com/testing

## Go-live checklist

1. The sandbox walk-through above works end to end, including a refund, a
   dispute and a failed renewal with a test clock; the key's request log
   shows no 403.
2. Live account activated (business details, bank account for payouts,
   statement descriptor), two-factor sign-in for the Dashboard.
3. Live restricted key with the same permissions, IP restricted; temporary
   setup key → `billing setup-catalog` → setup key deleted.
4. Live webhook endpoint (version `2026-11-18.endive`, the ten events),
   signing secret copied.
5. DNS for `pay.uplance.email`, `UPLANCEMAIL_PAY_HOST` and the live
   publishable key; invoice footer (§ 19 UStG), public details, payment
   methods (and the payment method domain for Apple Pay), Smart Retries and customer e-mails configured **in live mode**
   (sandbox settings do not carry over).
6. Privacy policy and terms updated (drafts below, after legal review);
   the Widerrufsbelehrung page (`/widerruf`), the footer links "Vertrag
   widerrufen" and "Verträge hier kündigen" checked on every page.
7. Env set on the server, restart, `/admin/tiers` → Stripe: mode "live", no
   problems; `GET /api/billing/plans` shows the prices;
   `https://pay.uplance.email/` answers a plain 404 with a valid
   certificate, and the browser console on `/checkout` (opened through a
   real pay link) shows no CSP errors.
8. Optional but recommended: the whitepaper note below and a security
   review of the payment origin (`internal/billing/pay.go`, `payweb/`).
9. Admin alert settings: `billing.risk` and `billing.attention` reach the
   owner (e-mail/push).
10. One real purchase with the owner's own card, then refund and cancel it
   in the Dashboard; check the tier goes back to free and the invoice shows
   the § 19 note.

## Consumers (Germany/EU)

The plans are sold to consumers too (owner's decision). What the code does
for that (legal review still needed, see the drafts below):

- **Button (§ 312j Abs. 3 BGB).** Stripe's own "Abonnieren" button does not
  meet the button rule. Purchases therefore use **Checkout Elements**
  (`ui_mode=elements`): Stripe's contact, payment and billing address
  fields in our page on pay.uplance.email, confirmed only by **our** button
  "Zahlungspflichtig abonnieren" ("Subscribe and pay") through
  `actions.confirm()`. (The embedded form `ui_mode=form` brings its own
  submit button, whose label we cannot set.) A new payment method keeps the
  embedded page (nothing is bought there). Checkout Elements has no
  `consent_collection` and no `tax_id_collection`: the terms are linked in
  the order summary, the VAT id is entered under "Plan & Abrechnung" →
  billing details (it is on every invoice from then on).
- **Order summary (§ 312j Abs. 2 BGB, Art. 246a EGBGB)** right above the
  button: plan, main features, price per interval, amount due today
  (Stripe's total), term/renewal/cancellation sentence, "keine
  Umsatzsteuer (§ 19 UStG)", links to AGB, Widerrufsbelehrung, Datenschutz.
  The server sends it with `POST /api/pay/session` (`summary`, `links`).
- **Consent to start early (§ 356 Abs. 4/5, § 357a Abs. 2 BGB).** A required
  checkbox (not ticked) with the text in `billing.ConsentDE/EN`
  (version `billing.ConsentVersion`); ticking it calls `POST
  /api/pay/consent {checkout, version}`, which stores version and time on
  the checkout row (no personal data, audit `billing.consent`); only then is
  the button enabled. A purchase completed without a stored consent is
  flagged (`billing.no_consent`, admin alert) and in a withdrawal nothing is
  kept for the days used.
- **Yearly plans (§ 309 Nr. 9 BGB).** A yearly subscription runs one year at
  the yearly price, then continues **monthly** at the monthly price,
  cancellable every month: as soon as billing sees a yearly subscription it
  puts it on a subscription schedule (phase 1 = the year, phase 2 = one month
  at the monthly price, then released; audit `billing.yearly_tail`). A
  cancellation drops the schedule, resuming brings it back; a plan change to
  a yearly price again means one year, then monthly. The pricing page, the
  order summary, the confirmation and the settings say so.
- **Contract confirmation (§ 312f Abs. 2 BGB)** in the account's own Uplance
  mailbox, in the same transaction that gives the plan (system mail, sealed
  like any mail; DE/EN by the account's language): provider (operator data
  of the legal pages), customer account, plan and features, price, start,
  term/renewal/cancellation, the consent text with its time (or that there
  is none), the AGB link, the full Widerrufsbelehrung (with the sentence on
  the withdrawal function) and the Muster-Widerrufsformular. Once per
  subscription (`billing_subscriptions.confirmed_at`, audit
  `billing.confirmation`).
- **Withdrawal function (§ 356a BGB)**, public, no sign-in: "Vertrag
  widerrufen" in every footer → `/widerrufen` (EN `/withdraw`), `POST
  /api/billing/withdrawal {name, identity, contract, confirmTo}`; final
  button "Widerruf bestätigen". **Processing:** within the withdrawal period
  (14 days from the day of the conclusion, to the end of the 14th day,
  German time) the subscription is cancelled at once and refunded:

  `refund = paid − round(paid × daysUsed / daysInPeriod)`

  (`paid` = the subscription's paid invoices; `daysInPeriod` = days of the
  paid period, e.g. 30/31 or 365; `daysUsed` = days begun since the
  conclusion up to the receipt, at least 1; no consent stored → full
  refund). Outside the period, or without a running subscription: recorded,
  the admins are told, nothing changes. Admins enter withdrawals received
  by e-mail/letter with "Widerruf erfassen" (`POST
  /api/admin/users/{id}/billing/withdraw {receivedAt, note}`).
- **Cancellation button (§ 312k BGB)**, public, no sign-in: "Verträge hier
  kündigen" in every footer → `/kuendigen` (EN `/cancel`), `POST
  /api/billing/cancellation {kind ordinary|extraordinary, reason, identity,
  contract, when, confirmTo}`, button "jetzt kündigen"; the result page shows
  the declaration with date/time (print, .txt). **Effect:** the subscription
  ends at the end of the current billing period (ordinary and
  extraordinary; an extraordinary one also goes to the admins with its
  reason; a later wanted end date is flagged for the admins).
- **Both forms:** the same answer whether or not the account or a contract
  exists (reference, time of receipt, declaration). Only the signed-in
  account holder's declaration is processed at once (the answer tells the
  end date / refund). Anyone can type an address, so a declaration by
  anyone else only asks the holder (mailbox notice; "Wartet auf Sie" under
  Plan & Abrechnung: confirm or "Nicht von mir"): a **withdrawal** waits for
  the confirmation (or an admin who verified the holder another way enters
  it with "Widerruf erfassen") and lapses after 30 days; a **cancellation**
  goes through after 7 days unless rejected. The time of receipt counts for
  every deadline; a cancellation confirmed only after a renewal is flagged
  for the admins (refund the renewal). No mailbox notice for accounts
  without a running subscription, one open declaration per kind and
  account. Acknowledgement of receipt at once (it confirms receipt, not
  validity): to the account's mailbox quoting the declaration; to the
  optional extra address the same for the signed-in holder, otherwise a
  fixed text (kind, reference, time, nothing typed). Free-text fields
  refuse web links, bare domains and phone numbers, checked on the NFKC
  form (`no_links`); the account field takes only an account number or an
  address; names are at most 100 characters. Rate limits: the signed-in
  holder 10 per hour per account and nothing else (nobody can lock the
  holder out); everyone else 5 per hour per client (`auth.ClientKey`: an
  IPv6 /64, Tor with the shared onion bucket of 100) and 300 per hour
  together; extra-address mails at most 200 a day and 1 a day per address.
  Declarations are kept 3 years (`billing_declarations`) as evidence.
- **Legal pages:** `/widerruf` (`/withdrawal`) is the Widerrufsbelehrung page
  (web/src/features/legal, new files); `TermsPage`/`PrivacyPage` are not
  changed here – the drafts below are for the owner.

## Voluntary support

A signed-in account (any plan, also free, also without a subscription) can
pay a one-time amount under "Plan & Abrechnung" → "Uplance Mail
unterstützen" (`/settings/plan#support`; the pricing page links there, via
the login when signed out): 5, 10 or 25 €, or a whole-euro amount from 3 to
500 €, EUR only (`internal/billing/support.go`; 3 € and not less: a cheap
one-off payment invites card testing on the shared Stripe account).

- **Wording.** It is *voluntary support* ("freiwillige Unterstützung"),
  never a donation: the operator is a business (§ 19 UStG), not a charity,
  so "Spende"/"donation" or `submit_type=donate` would mislead (§ 5 UWG).
  Nothing is given in return – no perks, no badge, no storage, no change to
  the plan or limits – so no consumer purchase rules apply (no withdrawal
  notice, no consent checkbox, no contract confirmation). The payment page
  and the terms (section 12 (10)) say: "Freiwillige Zahlung ohne
  Gegenleistung. Steuerlich nicht absetzbar; wir stellen keine
  Zuwendungsbestätigung aus. Dein Plan und deine Limits ändern sich
  nicht." (No "Spende", not even negated.) On request a support
  payment is refunded within 14 days – by hand in the Stripe Dashboard.
- **Flow.** `POST /api/billing/pay-link {purpose: "support", amount}` (cents,
  300–50000, whole euros; clearnet only; operator data complete; the pay-link
  rate limit and 3 support links a day per account) stores the amount on the single-use token
  (`billing_pay_tokens.amount`, migration 0005). The payment page makes a
  Checkout Session with `mode=payment`, `ui_mode=elements`, Managed Payments
  off, one line item `price_data {currency eur, unit_amount, product}`, our
  `client_reference_id`, `metadata[purpose]=support`, on the PaymentIntent a
  description and `metadata[purpose]=support` (Radar rules, the account's
  other integrations), the account's customer
  if it has one (else `customer_creation=if_required`), no subscription data,
  no consent. pay.js shows the amount and the notice; the button "Jetzt
  {Betrag} unterstützen" works once Stripe's fields are complete; `/done`
  thanks and leads back to `?support=thanks`.
- **Webhook.** Every Checkout Session must carry our
  `integration_identifier` and no payment link (anyone can put a
  `client_reference_id` on a payment link of the account's other products;
  the reference alone proves nothing; the page never gets the support
  reference either). `checkout.session.completed` / `async_payment_succeeded` of a
  payment-mode session with our reference and purpose support (or, the
  account deleted meanwhile, our integration id and metadata), `paid`, is
  recorded once by session id in `billing_support` (user id – NULL after
  the account is deleted –, amount, currency, session, payment intent),
  audited `billing.support`. No tier change, no customer link, no mail
  (Stripe's receipt). Other payment-mode sessions are ignored. A refund,
  dispute or fraud warning on a support charge is recorded as a risk like a
  plan's (found by its payment intent); other products' charges stay
  ignored. Rows are pruned after 2 years.
- **Product.** `UPLANCEMAIL_BILLING_SUPPORT_PRODUCT` (default
  `uplance_support`); `billing setup-catalog` makes it (name "Uplance Mail –
  freiwillige Unterstützung", statement descriptor "UPLANCE MAIL", metadata
  `kind=support`, no prices). Missing or archived at Stripe, the admin
  overview lists it as a problem and support answers
  `support_unavailable`; the plans keep working. The overview shows the
  count and sum of the last 30 days.

## Plan grants (v1.14.0)

A plan grant gives an account a tier for a limited time, on top of its base
tier (`users.tier_id`). Grants come from the Business trial, paid referrals
or an administrator (`tier_grants`, core migration 0018; source `trial`,
`referral` or `admin`).

- **Effective tier.** It is the higher of the base tier and an active grant
  (`starts_at <= now < ends_at`, not revoked). A grant only applies while
  the base tier is the default (free) tier. It never applies over a paid
  plan or a tier the team set by hand. If several grants run, the one with
  the largest storage quota wins, so grants never add up.
- **One function.** Every reader of tier limits goes through
  `store.EffectiveTier` / `EffectiveTierID` / `EffectiveTierAt` (Store and Tx):
  domains, aliases, booking pages, the mailbox count of a domain, and
  `UserLimits`. Tests are in `internal/store/grants_test.go`.
- **Sending never follows a grant.** `UserLimits` takes the sending limits
  (per hour, per day, recipients) and the send pool from the base tier only.
  A trial or a referral month raises storage, domains, aliases, mailboxes
  and booking pages, never sending.
- **Quota.** The grant's extra storage sits in `users.quota_grant_bytes`.
  It is kept apart from the base quota and the referral storage bonus, so
  ending a grant takes back exactly that amount. The "plan-grants" worker
  (`processGrants`, every minute, also with billing off) calls
  `SyncGrantQuotas`. That is all that happens at expiry: the grant ends, and
  nothing else is changed or deleted. Over the limit after the end, the
  account behaves as after a downgrade.
- **Domain mailboxes get no grant storage.** The storage an owner shares
  with the mailboxes on their domains (the pool) is the base tier's quota
  plus the bonus, never the grant's: a mailbox quota is taken only from the
  owner's base storage (`quota_bytes - quota_grant_bytes`), so the grant's
  storage stays with the owner and ends with the grant. Grant storage that
  v1.14.0 let an owner hand to a mailbox is taken back from those mailbox
  quotas when the grant ends (largest first, never below 1 byte; nothing
  deleted, a mailbox may be over quota as after a downgrade). The counts
  (domains, mailboxes) still follow the grant; what exists stays.
- **Pool writes are relative.** The domains code changes the owner's quota
  only by a difference (`store.MovePoolQuota`, one transaction together
  with the mailbox's quota), never by writing back a value it read, so a
  grant that starts or ends at the same moment is never overwritten
  (`TestDomainPoolGrantRace`).
- **Chains.** A new referral month starts when the last running grant of
  the same tier ends (`LatestGrantEnd`), so months queue up instead of
  overlapping.
- **Reminder.** Three days before a chain of grants ends, the account gets
  one notice (`plan_ending`, "Hinweise" page, DE/EN). `reminded_at` makes
  sure it is sent only once.
- **What the account sees.** `GET /api/billing` has `grant` (plan, source,
  end) and the plan page shows it with the days left.

## Founding price (v1.14.0)

The first 50 Business subscriptions pay **15 € a month or 150 € a year**
instead of 25/250 €. The lookup keys are `uplance_business_founding_monthly`
(1500) and `uplance_business_founding_yearly` (15000), on the product
`uplance_business`. `billing setup-catalog` creates them if they are
missing. Without these prices nothing changes: Business is sold at the
normal price.

- **Places** (`billing_founding_slots`, billing migration 0006). A Business
  checkout reserves a place in the same write transaction that counts the
  places in use. Every row that is not `released` counts, so
  `reserved + held + consumed + ended <= 50` always holds. Store writes are
  serialized, so two checkouts cannot both take the last place
  (`TestFoundingReservationRace`: 20 concurrent reservations with a limit of
  5, plus concurrent HTTP checkouts). The states are:
  - `reserved`: a checkout session is open. The session expires after 31
    minutes (`expires_at`, close to Stripe's minimum of 30), the same as
    the reservation.
  - `held`: the checkout finished and the subscription is not active yet.
  - `consumed`: the subscription runs at the founding price.
  - `ended`: the subscription ended, or moved to another plan or to a
    normal price. An ended place is not given back, and the account cannot
    get another one.

  A founding subscription is known by its place, not by its price still
  being the active founding price: the place records the founding price the
  subscription runs on (`price_id`, billing migration 0010). Running
  setup-catalog again with another amount (the lookup key moves to a new
  Price) or archiving a founding price does not end existing places. A
  later interval switch uses the current founding price.

  No backfill of `price_id` is needed: founding places (billing migration
  0006) and `price_id` (0010) both arrive with v1.14.0, and no earlier
  release has migration 0006 (v1.13.3 ships billing migrations 0001 to
  0005 only), so no production place can exist without its price. A place
  of a test or development database made between the two migrations
  records its price at its next sync while that price is still a current
  founding price; on such a database, let one sync run before running
  setup-catalog with a new amount.
  - `released`: the checkout never completed. The place is free again.
- **Holding places with throwaway accounts.** A place is reserved when
  the payment page makes the Checkout Session, not only when the buyer
  presses "Zahlungspflichtig abonnieren": the session's price is fixed when
  it is made, and the order summary must show that price before the button
  (§ 312j BGB), so reserving later would mean changing the price on the
  open page. Instead, reservations are kept short and few:
  - an account has at most one open reservation (a new checkout expires
    the older session and frees its place);
  - the reservation lasts 31 minutes;
  - an account that let 3 reservations expire unpaid (the session was
    left open until it ran out) within 24 hours gets the normal price at
    checkout until the day has passed (`foundingUnpaidPerDay`). A session
    replaced by the same buyer's next checkout (switching between monthly
    and yearly, a reload) and a founding subscription that never became
    active (a declined payment, reason `not_active`) do not count: both
    free the place at once, and an honest buyer should not lose the price
    for them;
  - so that reopening checkout before each session runs out cannot hold a
    place all day, all reservations of an account that ended unpaid within
    24 hours, replaced ones included, are also capped at 10
    (`foundingReservationsPerDay`).

  So one account holds a place for at most a few hours a day, and
  keeping all 50 places blocked would take hundreds of new accounts a day
  (sign-up has its own captcha and limits). No minimum account age is
  asked: a new customer buying at once is the normal case, and an age rule
  would give them the normal price for good.
- **When a place is released.** A reservation is freed only when its
  session can no longer be paid:
  - the `checkout.session.expired` webhook;
  - the worker asked Stripe and the session has expired (if Stripe says it
    is complete, the place moves to held);
  - the server expired an older session of the same account itself;
  - creating the session failed.

  If Stripe cannot be reached, the place stays reserved, so the count never
  goes over 50.
- **Monthly and yearly.** A founding subscription keeps the founding price
  when it switches between monthly and yearly (`priceFor`). After a yearly
  period it continues at the founding monthly price (§ 309 Nr. 9 BGB tail,
  `ensureYearlyTail`). A cancellation at the period end followed by a resume
  keeps the place. A move to Business Pro ends it.
- **Pricing page.** It shows the founding price, the normal price struck
  through, and "noch N von 50 Plätzen". The data comes from the public
  `GET /api/billing/plans` (`founding`: prices, left, limit; cached 30
  seconds). The plan page and the payment page's order summary show the founding
  amount too.
- **Admin.** The Stripe box on `/admin/tiers` shows the places (paying, in
  checkout, ended, left) and the founding prices, or a hint to run
  setup-catalog if they are missing.
- **Terms.** Section 12, paragraph 11.

## Paid referrals (v1.14.0)

This adds to the storage bonus of the invitation programme
(`internal/referral`). When an invited account pays its **first invoice**
for a plan, both sides get one month of Business.

- **Trigger.** `invoice.paid` → `onInvoicePaid`. The invoice must be paid,
  `amount_paid > 0`, belong to a subscription we know with a plan, and be
  the customer's first paid invoice of that kind (Stripe's invoice list).
  This way, accounts that already paid before v1.14.0 are not rewarded
  later. The referral must be confirmed (`qualified`, `referral.PaidReferral`),
  and the programme must be on (`referral.enabled`). Domain mailboxes take
  no part.
- **Pending referrals wait.** If the referral is still `pending` when the
  first invoice is paid, the decision is stored in
  `billing_referral_deferred` (billing migration 0009). The billing worker
  (`reconcileReferrals`, every minute) decides it once the programme
  qualifies the referral, exactly as on `invoice.paid` (first invoice,
  refund checks, yearly cap), and drops it once the programme refuses it.
- **What each side gets** (`billing_referral_rewards`, unique per referral
  and side, so a webhook arriving twice gives nothing extra):
  - on the free tier: a plan grant (`source=referral`) of one month,
    queued after any running grant;
  - on a subscription that entitles: a **Stripe balance credit** worth the
    monthly Business price the account actually pays (the founding monthly
    price for a founding subscription, otherwise the Business monthly price,
    also for Business Pro). Stripe sets it off against the next invoices.
    The idempotency key is `uplance-referral-credit-<id>`. If Stripe fails,
    the row stays `pending` and the worker retries;
  - on a tier the team set: nothing (`team_set`).
- **Yearly cap.** An inviter gets at most 12 paid rewards within 365 days
  (`referral.PaidRewardsPerYear`). Above that, the inviter's row is `none`
  with reason `yearly_cap`, and the invited account still gets its month.
- **Revocation.** The rewards of an invoice are taken back on any of:
  - `charge.refunded` with an amount;
  - `credit_note.created` with an amount;
  - `charge.dispute.closed` with status `lost`.

  The refund and dispute paths first check that the charge belongs to one
  of our customers (the Stripe account is shared), then ask Stripe for the
  charge's invoice. If Stripe cannot answer, the event fails and Stripe
  delivers it again (it is not recorded in `billing_events`); the retry is
  idempotent.
- **Referral refused or revoked later.** If the programme refuses or
  revokes a referral after its paid rewards were given (an administrator
  revokes it for abuse, the inviter is blocked, the new account is
  suspended), the same worker takes the rewards back as after a refund:
  the grant ends, the unused part of a credit is reversed (reason
  `referral_revoked`).
- **Refund before the decision.** Stripe keeps a refunded, credited or
  charged-back invoice `paid`, so the decision checks the payment itself:
  no rewards when the invoice has a credit note after payment, a charge of
  it is refunded (in part) or disputed, or the invoice is in
  `billing_reversed_invoices` (billing migration 0008). The refund, credit
  note and lost-dispute webhooks record every invoice of our customers
  there, rewarded or not, so an `invoice.paid` handled later (a retry after
  an outage) grants nothing for it.

  For both sides, a grant is revoked (ended now) and a credit is reversed
  with a balance transaction of the opposite sign (idempotent), but only
  the part that is still unused. The customer balance is one pool and
  Stripe does not say whose credit paid an invoice, so the reward is taken
  as used first: `max(0, min(amount - debits since, credit on the balance
  now))`, where "debits since" adds up every positive balance transaction
  posted after the reward's own one (credit set off against an invoice,
  other reversals, debits; read from the customer's balance transaction
  list, newest first, down to the reward's transaction). Credit added
  after the reward (the refund's own credit note to the balance, a
  proration credit, another referral credit) is therefore never taken, and
  neither is more than the credit on the balance now (Stripe keeps a credit
  as a negative balance). When the attribution is unclear, this takes back
  less, never more; if the reward's transaction is not in the list, nothing
  is taken back. What Stripe already set off against an invoice stays used,
  so a reversal never makes a customer pay more (terms §12 (13)). The
  amount is stored in
  `reversed_amount` (billing migration 0007) before the Stripe call, so a
  retry posts the same amount under the same idempotency key. Stripe keeps
  an idempotency key for 24 hours while `reversed_amount` is kept for
  good: a reversal whose Stripe call went through but whose local write
  failed, retried more than a day later, would post again (the row is
  marked revoked right after the call, so this needs a failed database
  write; check the customer's balance transactions in that case). A key
  reused with another amount (an attempt by a build from before
  `reversed_amount`) cannot happen in production: no such build was
  released. Every grant,
  credit and revocation is audited (`billing.referral_reward`,
  `billing.referral_reward_revoked` with `reversed`).
- **Terms.** Section 12, paragraph 13.

## Business trial (v1.14.0)

An account can try Business for **14 days**, with no card and no Stripe
involved: `POST /api/billing/trial` (own account, CSRF like every user
route, rate-limited). It starts a plan grant with `source=trial`.

- **Who.** Accounts on the free tier that are at least 3 days old and
  never had a subscription (ever paid). Not for administrators, team-set
  tiers, accounts with a running grant, or a domain owner's mailboxes.
- **Once.** It is allowed once per account (unique index
  `tier_grants_one_trial`) and once per address (`tier_trials_used`: an HMAC
  of the canonical address, kept 3 years, so a deleted and re-registered
  address gets no second trial). The checks are repeated inside the write
  transaction that inserts the grant, so two parallel requests cannot both
  pass.
- **Switch.** It is **off by default**. An administrator turns it on in the
  Stripe box on `/admin/tiers` (`PUT /api/admin/billing/trial
  {"enabled":true}`, admins only, audited). The setting is
  `billing.trial.enabled`. Turning it off stops new trials; running ones
  continue.
- **What the account sees.** "14 Tage Business testen" on the plan page
  (`/settings/plan#trial`) while it is eligible, then the grant with the days
  left. There is a reminder notice three days before the end, and the
  pricing page mentions the trial. Refusals answer 409 `trial_<reason>`.
- **Terms.** Section 12, paragraph 12.

## v1.14.0 deploy steps

1. Deploy the release as usual. The migrations run on start (core 0018,
   billing 0006-0010).
2. Run `UPLANCEMAIL_STRIPE_SETUP_KEY=rk_live_… uplancemail billing setup-catalog`
   once with the live key. It creates the two founding prices and reports
   the rest as "exists".
3. In the live webhook endpoint, add the events `checkout.session.expired`,
   `credit_note.created` and `charge.dispute.closed`.
4. Turn the Business trial on in the Stripe box on `/admin/tiers` if
   wanted.
5. Check that the invitation programme is on (`referral.enabled`) for paid
   referrals.
6. The terms are at version 2026-12-12.1 (section 12, paragraphs 11–13).
   The changes are only in the users' favour, so the existing one-time
   terms notice informs and no new consent is needed.

## Legal drafts (proposals – need legal review)

**Nothing below is in the app yet.** The texts in
`web/src/features/legal` stay unchanged until a lawyer or the owner has
reviewed these drafts. Points that need a decision first:

- **Consumers:** decided – the plans are sold to consumers too (see  "Consumers" above). To review: the button and order summary, the  consent text, the Wertersatz formula, the withdrawal and cancellation  forms (no sign-in; § 356a and § 312k BGB), the yearly → monthly rule, the  contract confirmation, and the drafts below (incl. § 327r BGB and price  changes only with consent).
- Retention periods for invoices and booking records (currently 8 years for
  booking records and invoices after the 2025 change of § 147 AO / § 14b
  UStG; check).
- Stripe's role: processor for payments on our behalf and an independent
  controller for its own fraud prevention and regulatory duties.

### Privacy policy section (DE)

> **Zahlungsabwicklung über Stripe**
>
> Wenn Sie einen kostenpflichtigen Plan (Business oder Business Pro) buchen,
> wickeln wir die Zahlung über Stripe Payments Europe, Ltd., 1 Grand Canal
> Street Lower, Grand Canal Dock, Dublin, D02 H210, Irland („Stripe“) ab.
> Ihre Zahlungsdaten geben Sie ausschließlich in das Zahlungsformular von
> Stripe ein; Kartennummern, Bankverbindungen und andere Zahlungsdaten
> erreichen unsere Server zu keinem Zeitpunkt.
>
> **Zahlungsseite pay.uplance.email:** Das Zahlungsformular (Stripe
> Checkout) wird auf unserer eigenen Zahlungsseite `pay.uplance.email`
> eingebettet, die dafür das Skript Stripe.js von `js.stripe.com` lädt.
> Dabei kann Stripe Geräte- und Nutzungsdaten zur Betrugsvermeidung erheben
> (z. B. IP-Adresse, Browser- und Geräteinformationen, Eingabeverhalten im
> Formular) und dafür Cookies oder ähnliche Techniken einsetzen. Diese
> Zahlungsseite ist vom Webmail getrennt (eigene Adresse, kein Zugriff auf
> Ihr Postfach, Ihre Schlüssel oder Ihre Anmeldung): **In Uplance Mail
> selbst wird Stripe.js nie geladen.** Sie gelangen nur über einen
> einmaligen, 15 Minuten gültigen Link aus den Einstellungen dorthin.
> Rechtsgrundlage für das Laden von Stripe.js: Art. 6 Abs. 1 lit. b DSGVO
> (Zahlung) und § 25 Abs. 2 Nr. 2 TDDDG (unbedingt erforderlich für den
> vom Nutzer gewünschten Zahlungsdienst) [rechtlich prüfen].
>
> **Abrechnungsdaten in den Einstellungen:** Name, Firma, Rechnungsanschrift,
> E-Mail-Adresse für Rechnungen und USt-IdNr., die Sie unter „Plan &
> Abrechnung" ändern, senden wir direkt an Stripe; wir speichern sie nicht.
> Zahlungsmethode (nur Kartentyp und die letzten vier Ziffern) und
> Rechnungen werden bei jedem Aufruf bei Stripe abgefragt und nicht bei
> uns gespeichert.
>
> **Welche Daten Stripe verarbeitet:** E-Mail-Adresse für Rechnungen und
> Belege, Name bzw. Firmenname, Rechnungsanschrift, ggf. USt-IdNr.,
> Zahlungsdaten (z. B. Kartennummer, IBAN), Rechnungs- und Zahlungshistorie
> sowie Daten, die Stripe zur Betrugsvermeidung selbst erhebt (z. B.
> IP-Adresse, Geräte- und Browserinformationen).
>
> **Was wir an Stripe übermitteln:** nur den gewählten Plan und eine
> zufällige Kennung des Bestellvorgangs. Ihre Kontonummer, Ihre
> Wiederherstellungs-E-Mail-Adresse, Ihren Anzeigenamen und den Inhalt Ihres
> Postfachs übermitteln wir nicht.
>
> **Was wir speichern:** die von Stripe vergebenen Kennungen (Kunden- und
> Abonnementnummer), den gebuchten Plan und Preis, den Status des
> Abonnements, das Ende des Abrechnungszeitraums und ob es gekündigt ist;
> bei Rückbuchungen, Erstattungen oder Betrugswarnungen deren Kennung,
> Betrag und Grund. Änderungen Ihres Plans stehen 12 Monate in unserem
> Protokoll.
>
> **Rechtsgrundlagen:** Art. 6 Abs. 1 lit. b DSGVO (Erfüllung des Vertrags
> über den kostenpflichtigen Plan), Art. 6 Abs. 1 lit. c DSGVO (gesetzliche
> Aufbewahrungspflichten für Rechnungen und Buchungsbelege) und, soweit
> Stripe Zahlungen auf Betrug prüft, Art. 6 Abs. 1 lit. f DSGVO (berechtigtes
> Interesse an sicheren Zahlungen).
>
> **Übermittlung in die USA:** Stripe kann Daten an die Stripe, Inc. in den
> USA übermitteln. Stripe ist nach dem EU-US Data Privacy Framework
> zertifiziert (Angemessenheitsbeschluss der EU-Kommission, Art. 45 DSGVO);
> ergänzend gelten Standardvertragsklauseln (Art. 46 Abs. 2 lit. c DSGVO).
> Für eigene Zwecke (z. B. Betrugsvermeidung, gesetzliche Pflichten als
> Zahlungsdienstleister) ist Stripe selbst verantwortlich:
> https://stripe.com/de/privacy.
>
> **Speicherdauer:** Abonnementdaten, solange Ihr Konto besteht. Löschen Sie
> Ihr Konto, kündigen wir laufende Abonnements sofort und löschen unsere
> Einträge; Einträge zu Rückbuchungen und Erstattungen bewahren wir ohne
> Bezug zu Ihrem Konto bis zu 2 Jahre auf. Rechnungen und Buchungsbelege
> bewahren wir (bei Stripe und in unserer Buchhaltung) für die gesetzliche
> Frist auf.

### Privacy policy section (EN)

> **Payments through Stripe**
>
> When you book a paid plan (Business or Business Pro), payment is handled by
> Stripe Payments Europe, Ltd., 1 Grand Canal Street Lower, Grand Canal Dock,
> Dublin, D02 H210, Ireland ("Stripe"). You enter your payment details only
> into Stripe's payment form; card numbers, bank details and other payment
> data never reach our servers.
>
> **Payment page pay.uplance.email:** Stripe's payment form (Stripe
> Checkout) is embedded on our own payment page `pay.uplance.email`, which
> loads the script Stripe.js from `js.stripe.com` for it. Stripe may collect
> device and usage data there to prevent fraud (e.g. IP address, browser and
> device information, how the form is filled in) and use cookies or similar
> techniques for it. This payment page is separate from the webmail (its own
> address, no access to your mailbox, your keys or your sign-in): **Stripe.js
> is never loaded in Uplance Mail itself.** You only get there through a
> single-use link from the settings, valid for 15 minutes. Legal basis for
> loading Stripe.js: Art. 6(1)(b) GDPR (payment) and § 25(2) no. 2 TDDDG
> (strictly necessary for the payment service you asked for) [legal review].
>
> **Billing details in the settings:** the name, company, billing address,
> invoice e-mail address and VAT id you change under "Plan & billing" are
> sent straight to Stripe; we do not store them. The payment method (card
> brand and last four digits only) and the invoices are fetched from Stripe
> each time and not stored by us.
>
> **Data Stripe processes:** the e-mail address for invoices and receipts,
> your name or company name, billing address, VAT id if given, payment
> details (e.g. card number, IBAN), invoice and payment history, and data
> Stripe collects itself to prevent fraud (e.g. IP address, device and
> browser information).
>
> **What we send to Stripe:** only the plan you chose and a random
> identifier of the checkout. We do not send your account number, your
> recovery e-mail address, your display name or anything from your mailbox.
>
> **What we store:** Stripe's identifiers (customer and subscription id),
> the plan and price, the subscription's status, the end of the billing
> period and whether it is cancelled; for chargebacks, refunds or fraud
> warnings their identifier, amount and reason. Changes of your plan are kept
> in our log for 12 months.
>
> **Legal bases:** Art. 6(1)(b) GDPR (performance of the contract for the
> paid plan), Art. 6(1)(c) GDPR (statutory retention of invoices and booking
> records) and, where Stripe screens payments for fraud, Art. 6(1)(f) GDPR
> (legitimate interest in secure payments).
>
> **Transfers to the US:** Stripe may transfer data to Stripe, Inc. in the
> US. Stripe is certified under the EU-US Data Privacy Framework (adequacy
> decision of the European Commission, Art. 45 GDPR); standard contractual
> clauses apply in addition (Art. 46(2)(c) GDPR). For its own purposes (e.g.
> fraud prevention, its legal duties as a payment provider) Stripe is a
> controller itself: https://stripe.com/privacy.
>
> **Retention:** subscription data as long as your account exists. When you
> delete your account we cancel running subscriptions at once and delete our
> records; records of chargebacks and refunds are kept without a link to
> your account for up to 2 years. Invoices and booking records are kept (at
> Stripe and in our accounts) for the statutory period.

### Privacy policy additions (DE) – consumers

> **Cookies und lokaler Speicher auf pay.uplance.email:** Auf der
> Zahlungsseite setzt Stripe zur Betrugsvermeidung und zur Abwicklung der von
> Ihnen gewünschten Zahlung Cookies und nutzt lokalen Speicher. Das ist für
> die Zahlung unbedingt erforderlich (§ 25 Abs. 2 Nr. 2 TDDDG); eine
> Einwilligung ist dafür nicht nötig. Uplance Mail selbst (das Webmail)
> setzt keine Cookies von Dritten und lädt keine Skripte von Stripe.
>
> **Ihre Erklärung zum Leistungsbeginn:** Wenn Sie beim Kauf bestätigen, dass
> wir vor Ablauf der Widerrufsfrist mit der Leistung beginnen sollen,
> speichern wir, welche Fassung des Textes Sie bestätigt haben und wann
> (zum Kauf, ohne weitere Angaben zu Ihrer Person) – Art. 6 Abs. 1 lit. c
> DSGVO (Nachweis nach § 356 Abs. 4, § 357a Abs. 2 BGB).
>
> **Widerrufs- und Kündigungserklärungen:** Erklärungen über die
> Widerrufsfunktion („Vertrag widerrufen“) und den Kündigungsbutton
> („Verträge hier kündigen“) speichern wir mit ihrem Inhalt (Name, wenn
> angegeben, Konto, Vertrag, ggf. Grund und zusätzliche E-Mail-Adresse für
> die Bestätigung) und dem Zeitpunkt des Eingangs drei Jahre lang als
> Nachweis (Art. 6 Abs. 1 lit. c und f DSGVO). An die zusätzliche
> E-Mail-Adresse senden wir nur die Eingangsbestätigung.

### Privacy policy additions (EN) – consumers

> **Cookies and local storage on pay.uplance.email:** On the payment page
> Stripe sets cookies and uses local storage to prevent fraud and to process
> the payment you asked for. This is strictly necessary for the payment
> (§ 25(2) no. 2 TDDDG); no consent is needed for it. Uplance Mail itself
> (the webmail) sets no third-party cookies and loads no scripts from Stripe.
>
> **Your request to start the service:** if you confirm at the purchase that
> we should start before the withdrawal period ends, we store which version
> of the text you confirmed and when (with the purchase, nothing else about
> you) – Art. 6(1)(c) GDPR (evidence under § 356(4), § 357a(2) BGB).
>
> **Withdrawal and cancellation declarations:** declarations sent with the
> withdrawal function ("Withdraw from contract") and the cancellation button
> ("Cancel contracts here") are stored with their content (name if given,
> account, contract, reason if any, extra e-mail address for the
> confirmation) and the time of receipt for three years as evidence (Art.
> 6(1)(c) and (f) GDPR). The extra address only receives the acknowledgement
> of receipt.

### Terms section for paid plans (DE)

> **§ X Kostenpflichtige Pläne**
>
> (1) **Angebot.** Neben dem kostenlosen Plan bieten wir die Pläne „Business“
> (25 € pro Monat oder 250 € für ein Jahr) und „Business Pro“ (69 € pro
> Monat oder 690 € für ein Jahr) an, für Verbraucher und Unternehmer;
> individuelle Pläne können gesondert vereinbart werden. Der
> Leistungsumfang ergibt sich aus der Preisseite
> (https://uplance.email/preise) und der Bestellübersicht zum
> Zeitpunkt der Bestellung. Alle Preise sind Endpreise; gemäß § 19 UStG wird
> keine Umsatzsteuer berechnet.
>
> (2) **Vertragsschluss.** Die Bestellung erfolgt auf unserer Zahlungsseite
> (pay.uplance.email). Mit dem Klick auf „Zahlungspflichtig abonnieren“
> geben Sie ein verbindliches Angebot ab; der Vertrag kommt zustande, wenn
> die Zahlung bestätigt ist. Wir bestätigen den Vertrag unverzüglich in
> Ihrem Uplance-Postfach (Vertragsbestätigung mit diesen Bedingungen und der
> Widerrufsbelehrung).
>
> (3) **Laufzeit, Verlängerung, Kündigung.** Monatliche Pläne laufen einen
> Monat und verlängern sich jeweils um einen Monat, wenn sie nicht zum Ende
> des laufenden Monats gekündigt werden. Jahrespläne laufen ein Jahr zum
> Jahrespreis; danach läuft der Vertrag **monatlich** zum Monatspreis des
> Plans weiter und ist zum Ende jedes Monats kündbar – er verlängert sich
> nicht stillschweigend um ein weiteres Jahr. Sie kündigen in den
> Einstellungen unter „Plan & Abrechnung“ oder über „Verträge hier kündigen“
> (https://uplance.email/kuendigen, ohne Anmeldung), auch in Textform
> (E-Mail an [Adresse]). Das Recht zur außerordentlichen Kündigung aus
> wichtigem Grund bleibt unberührt.
>
> (4) **Zahlung.** Der Preis ist zu Beginn jedes Abrechnungszeitraums im
> Voraus fällig und wird über Stripe eingezogen. Schlägt eine Zahlung fehl,
> versucht Stripe den Einzug bis zu [zwei Wochen] lang erneut; so lange
> bleibt der Plan bestehen. Bleibt die Zahlung aus, endet das Abonnement und
> Ihr Konto wird auf den kostenlosen Plan umgestellt. Daten werden dabei
> nicht gelöscht; übersteigt Ihr Speicher das Limit des kostenlosen Plans,
> können bis zur Freigabe von Speicher keine neuen Nachrichten empfangen
> werden.
>
> (5) **Planwechsel.** Ein Wechsel auf einen höheren Plan oder vom Monats-
> auf den Jahresplan wirkt sofort; der Unterschied für den laufenden
> Zeitraum wird anteilig berechnet und vor der Bestätigung angezeigt. Ein
> Wechsel auf einen niedrigeren Plan oder einen kürzeren Zeitraum wirkt zum
> Ende des laufenden Abrechnungszeitraums. Für einen neu gewählten
> Jahreszeitraum gilt Absatz 3 Satz 2 entsprechend.
>
> (6) **Widerrufsrecht für Verbraucher.** Verbrauchern steht ein
> Widerrufsrecht nach Maßgabe der Widerrufsbelehrung
> (https://uplance.email/widerruf) zu. Sie können den Widerruf
> insbesondere über die Widerrufsfunktion „Vertrag widerrufen“
> (https://uplance.email/widerrufen) erklären. Verlangen Sie bei der
> Bestellung ausdrücklich, dass wir vor Ablauf der Widerrufsfrist mit der
> Leistung beginnen, zahlen Sie im Fall des Widerrufs einen angemessenen
> Betrag für die bis dahin erbrachte Leistung; wir berechnen ihn tagesgenau
> anteilig (gezahlter Betrag × genutzte Tage ÷ Tage des bezahlten
> Zeitraums) und erstatten den Rest.
>
> (7) **Änderungen der Leistung (§ 327r BGB).** Wir dürfen die Leistung
> (Funktionen, technische Umsetzung) über das zur Aufrechterhaltung der
> Vertragsmäßigkeit Erforderliche hinaus nur aus einem triftigen Grund
> ändern: Anpassung an geänderte Rechtsvorschriften oder behördliche
> Vorgaben, Behebung von Sicherheitslücken, Anpassung an technische
> Entwicklungen (z. B. neue Protokolle oder Verschlüsselungsverfahren) oder
> Wegfall eines Dienstes eines Dritten, auf den die Leistung angewiesen ist.
> Die Änderung ist für Sie kostenlos. Wir informieren Sie klar und
> verständlich auf einem dauerhaften Datenträger (Nachricht in Ihr
> Uplance-Postfach) rechtzeitig vorher. Beeinträchtigt die Änderung Ihren
> Zugang zur Leistung oder deren Nutzbarkeit mehr als nur unerheblich,
> können Sie den Vertrag innerhalb von 30 Tagen nach der Information bzw.
> der Änderung unentgeltlich kündigen; bereits gezahlte Beträge für die Zeit
> nach Vertragsende erstatten wir anteilig.
>
> (8) **Preisänderungen.** Preise laufender Abonnements ändern wir nur mit
> Ihrer Zustimmung. Wir teilen eine geplante Änderung mindestens [sechs
> Wochen] vorher in Ihrem Uplance-Postfach mit. Stimmen Sie nicht zu, läuft
> das Abonnement zum bisherigen Preis bis zum Ende des Abrechnungszeitraums
> weiter und endet dann, sofern Sie nicht vorher zustimmen; Sie können es
> auch jederzeit nach Absatz 3 kündigen. Eine einseitige
> Preisanpassungsklausel gibt es nicht.
>
> (9) **Massenversand (Business Pro).** Business Pro berechtigt dazu,
> Massenversand (z. B. Newsletter an Empfänger, die eingewilligt haben) über
> einen eigenen Versand-Pool zu beantragen. Die Freigabe erfolgt nach
> unserer Prüfung; ein Anspruch darauf besteht nicht. Bei Missbrauch können
> wir sie widerrufen. Endet der Plan oder wechseln Sie auf einen Plan ohne
> Massenversand, endet auch die Freigabe.

### Terms section for paid plans (EN)

> **§ X Paid plans** (translation; the German version is binding)
>
> (1) **Offer.** Besides the free plan we offer "Business" (25 € a month or
> 250 € for one year) and "Business Pro" (69 € a month or 690 € for one
> year), to consumers and businesses; custom plans can be agreed
> separately. What a plan includes is shown on the
> pricing page (https://uplance.email/pricing) and in the order summary
> at the time of the order. All prices are final; no VAT is charged under the
> small business scheme (§ 19 UStG).
>
> (2) **Conclusion of the contract.** You order on our payment page
> (pay.uplance.email). Clicking "Subscribe and pay" is a binding offer; the
> contract is concluded when the payment is confirmed. We confirm the
> contract without delay in your Uplance mailbox (contract confirmation with
> these terms and the withdrawal instructions).
>
> (3) **Term, renewal, cancellation.** Monthly plans run for one month and
> renew by one month unless cancelled to the end of the current month.
> Yearly plans run for one year at the yearly price; after that the contract
> continues **monthly** at the plan's monthly price and can be cancelled to
> the end of any month – it does not renew tacitly by another year. You
> cancel in the settings under "Plan & billing" or with "Cancel contracts
> here" (https://uplance.email/cancel, no sign-in needed), or in text
> form (e-mail to [address]). The right to terminate for cause remains.
>
> (4) **Payment.** The price is due in advance at the start of each billing
> period and is collected through Stripe. If a payment fails, Stripe retries
> it for up to [two weeks]; the plan stays meanwhile. If the payment is not
> made, the subscription ends and your account moves to the free plan. No
> data is deleted; if your storage exceeds the free plan's limit, no new
> messages can be received until there is room.
>
> (5) **Plan changes.** A change to a higher plan or from monthly to yearly
> takes effect at once; the difference for the current period is prorated
> and shown before you confirm. A change to a lower plan or a shorter period
> takes effect at the end of the current billing period. A newly chosen
> yearly period is followed by monthly terms as in paragraph 3.
>
> (6) **Right of withdrawal for consumers.** Consumers have a right of
> withdrawal as set out in the withdrawal instructions
> (https://uplance.email/withdrawal), in particular through the
> withdrawal function "Withdraw from contract"
> (https://uplance.email/withdraw). If you expressly asked at the order
> that we start before the withdrawal period ends, you pay a reasonable
> amount for the service provided until the withdrawal; we compute it per
> day (amount paid × days used ÷ days of the paid period) and refund the
> rest.
>
> (7) **Changes to the service (§ 327r BGB).** Beyond what is needed to keep
> the service in conformity, we change it (features, technical
> implementation) only for a valid reason: new legal or regulatory
> requirements, fixing security issues, technical developments (e.g. new
> protocols or encryption methods), or the end of a third-party service the
> service depends on. The change costs you nothing. We inform you clearly
> and comprehensibly on a durable medium (a message to your Uplance mailbox)
> in good time beforehand. If the change impairs your access to or the
> usability of the service more than marginally, you may terminate the
> contract free of charge within 30 days of the information or the change;
> amounts paid for the time after the end are refunded pro rata.
>
> (8) **Price changes.** We change the price of a running subscription only
> with your consent. We announce a planned change at least [six weeks]
> beforehand in your Uplance mailbox. If you do not agree, the subscription
> continues at the old price to the end of the billing period and then ends,
> unless you agree before; you can also cancel any time under paragraph 3.
> There is no unilateral price adjustment clause.
>
> (9) **Bulk sending (Business Pro).** Business Pro entitles you to apply for
> bulk sending (e.g. newsletters to recipients who opted in) through a
> sending pool of your own. We approve it after a review; there is no right
> to it. We may withdraw it in case of abuse. It ends with the plan, or when
> you change to a plan without bulk sending.

### Whitepaper note (proposal, not applied)

For `web/src/features/legal/WhitepaperPage.tsx` (owner's decision; the page
is not changed by this feature):

> **DE – Zahlungen.** Bezahlte Pläne werden über Stripe abgerechnet. Das
> Zahlungsformular von Stripe (Stripe.js) läuft ausschließlich auf der
> eigenen Zahlungsseite `pay.uplance.email`, nie im Webmail: Die Seite hat
> eine eigene Herkunft (Origin), keine Anmeldung, keinen Zugriff auf
> Schlüssel oder Postfach, eine eigene strenge Content Security Policy und
> wird nur über einen einmaligen, 15 Minuten gültigen Link erreicht. Das
> Sitzungs-Cookie des Webmails gilt nur für `uplance.email`, und
> Anfragen von der Zahlungsseite an die Webmail-API werden abgewiesen. Wir
> speichern nur Stripes Kennungen und den Status des Abos – keine
> Kartendaten, keine Rechnungsanschrift.
>
> **EN – Payments.** Paid plans are billed through Stripe. Stripe's payment
> form (Stripe.js) runs only on the separate payment page
> `pay.uplance.email`, never in the webmail: that page has an origin of its
> own, no sign-in, no access to keys or mailbox, its own strict Content
> Security Policy, and is reached only through a single-use link valid for
> 15 minutes. The webmail's session cookie is valid for
> `uplance.email` only, and requests from the payment page to the
> webmail API are refused. We keep only Stripe's ids and the
> subscription's state – no card data, no billing address.
