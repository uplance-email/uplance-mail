# Bookkeeping from Stripe (`internal/books`)

An operator-only report of everything that happens on the **whole Stripe
account**: Uplance Mail plans and voluntary support (`internal/billing`), and
the owner's other products sold through the same account (the uptime
monitoring service, "Canna sourcecode", anything else). Once a month the
owner gets the previous month in the Uplance mailbox; the same figures and
downloads are on `/admin/books` ("Buchhaltung", owner only).

The owner is a Kleinunternehmer (§ 19 UStG) and charges no VAT. The report
sorts the bookings for the books (EÜR) and watches the Kleinunternehmer
limits. **It is not tax advice** and files nothing: see "What it does not
do".

## Setup

1. Stripe Dashboard → Developers → API keys → **Create restricted key**,
   name `uplancemail-books`. Permissions (everything else: **None**; all
   **Read**, nothing writes):

   | Resource | Permission | Calls |
   |---|---|---|
   | Balance (balance transactions) | Read | `GET /v1/balance_transactions` (the period, paginated) |
   | Charges | Read | `GET /v1/charges/{id}` with `expand[]=payment_intent` |
   | PaymentIntents | Read | the expanded `payment_intent` of a charge (its metadata `purpose=support`) |
   | Refunds | Read | `GET /v1/refunds/{id}` (the refunded charge) |
   | Disputes | Read | `GET /v1/disputes/{id}` (the disputed charge) |
   | Invoices (incl. invoice payments) | Read | `GET /v1/invoice_payments?payment[type]=payment_intent&payment[payment_intent]=…`, `GET /v1/invoices/{id}` (number, lines) |
   | Checkout Sessions | Read | `GET /v1/checkout/sessions?payment_intent=…`, `GET /v1/checkout/sessions/{id}/line_items` |
   | Products | Read | `GET /v1/products/{id}` (the product's name) |

   Not needed: Payouts and Prices (a payout is booked from its balance
   transaction; the product comes from the invoice line or the line item).
   If the Dashboard lists "Invoice payments" separately from "Invoices",
   give it Read too. Then check the key's request log (API keys → ⋯ → View
   request logs) for `403` answers after the first run.
2. Restrict the key to the server's address, like billing's key.
3. Set it on the server and restart:

   ```
   UPLANCEMAIL_BOOKS_STRIPE_KEY=rk_live_…
   ```

This key is **separate from billing's** (`UPLANCEMAIL_STRIPE_API_KEY`) and
never reused for it: the module stays off (and says why) when both are the
same. A live secret key (`sk_live_…`, full write access) is refused (off,
with a problem on the page); `sk_test_…` works for trying it out, with a
warning. Only an `rk_live_…` key stores reports and sends mail (see
"Monthly job").
Without the key the module is off: `/admin/books` says "nicht eingerichtet"
with this hint, the other routes answer 404 `books_not_configured`, Stripe is never called;
the worker only prunes old records.

| Variable | Meaning |
|---|---|
| `UPLANCEMAIL_BOOKS_STRIPE_KEY` | the read-only restricted key; unset = off |
| `UPLANCEMAIL_BILLING_SUPPORT_PRODUCT` | billing's support product (default `uplance_support`), checked exactly as billing does: not a product id = billing has support off, so nothing is booked as support (a problem on the page) |

## Data source and classification

All balance transactions created in `[start, end)` of the period, the
period's bounds in **Europe/Berlin** time (a booking at 23:30 UTC on 31
October is 1 November in Berlin and belongs to November). Per transaction:
date (Berlin), id, type, source id, amount, fee, net, currency,
`available_on`.

| Stripe type | Art | Kategorie |
|---|---|---|
| `charge`, `payment` | Einnahme | Umsatzerlöse (§ 19 UStG) or Freiwillige Unterstützung |
| `refund`, `payment_refund` | Erstattung | that of the refunded charge |
| `refund_failure`, `payment_reversal`, `payment_failure_refund` | Erstattung storniert (adds back) | that of the refunded charge |
| `adjustment` of a dispute (`reporting_category` `dispute` / `dispute_reversal`, or a `du_`/`dp_` source) | Rückbuchung / Rückbuchung zurück | that of the disputed charge |
| `stripe_fee` (Billing, Radar, other Stripe fees), `stripe_fx_fee`, `tax_fee` | Stripe-Gebühr (separat) | Betriebsausgabe |
| `payout` | Auszahlung | Geldtransit (not income) |
| `payout_cancel`, `payout_failure` | Auszahlung zurückgebucht | Geldtransit |
| anything else | Sonstiges (type) | – |

The per-transaction `fee` of a charge (and of a dispute: the dispute fee,
returned on reversal) is a Stripe processing fee.

**Product.** For income, refunds and disputes the charge is followed to what
it paid for: invoice payment of the PaymentIntent → invoice → first line's
`pricing.price_details.product` (subscriptions, invoices; also the invoice
number), else the Checkout Session of the PaymentIntent → its line items →
`price.product` (one-off Checkout), else "unbekannt". The product's name is
read from Stripe. Every object is read once per run (in-memory cache).

**Category.** Voluntary support – the support product, or metadata
`purpose=support` on the PaymentIntent (or its Checkout Session) – is
"Freiwillige Unterstützung (nicht steuerbar, kein Umsatz)". Everything else,
"unbekannt" included, is "Umsatzerlöse (§ 19 UStG)".

**Personal data.** The journal, the mails and the database hold Stripe's
ids (charges, refunds, disputes, payouts, balance transactions), amounts,
dates, product names **as set at Stripe** and invoice numbers. The ids are
**pseudonymous**: they name no one, but whoever can sign in to the Stripe
Dashboard can look the customer up by them. They are needed as the voucher
reference of each booking (Belegprinzip) and are kept for the retention
below (§ 147 AO; erasure does not apply while the law requires keeping
them, Art. 17(3)(b) GDPR). Customer names, e-mail addresses, addresses and
charge descriptions are never written anywhere (they may be in Stripe's
answers in memory). A product name is whatever the account's owner named
the product at Stripe; it should not contain personal data. The only
description kept is that of a Stripe fee transaction (Stripe's own text,
e.g. "Billing - Usage Fee"), in the column Produkt.

## Outputs

**Buchungsjournal (CSV)**, month or calendar year: UTF-8 with BOM (Excel),
semicolons, CRLF, decimal comma without thousands separator, dates
`DD.MM.YYYY`. Columns:

`Datum; Beleg (Stripe-ID); Art; Produkt; Kategorie; Brutto; Gebühr; Netto; Währung; Rechnungsnummer; Verfügbar ab`

(Beleg is the source object – charge, refund, dispute, payout – or the
balance transaction when there is none. Text that a spreadsheet would read
as a formula gets a leading `'`.)

**Summary**, the period and the year to date (EUR; transactions in another
currency are in the journal, counted, not summed):

- Umsatzerlöse (Leistungen), brutto; Erstattungen; Rückbuchungen (Saldo);
  **Umsatzerlöse netto** (the turnover of § 19 UStG)
- Nicht steuerbare Einnahmen (freiwillige Unterstützung), netto
- Sonstiges
- Betriebsausgaben: Stripe-Zahlungsgebühren (sum of the transactions'
  fees) and Stripe-Gebühren (separat) (`stripe_fee`), with the note:
  "Einige Stripe-Gebühren (z. B. Billing, Radar) sind umsatzsteuerpflichtig;
  dafür schuldest du die Umsatzsteuer als Leistungsempfänger (Reverse
  Charge, § 13b UStG) – mit der monatlichen Steuerrechnung von Stripe
  abgleichen."
- Saldo (Einnahmen − Ausgaben, ohne Geldtransit)
- Auszahlungen an das Bankkonto (Geldtransit)

Cash principle, stated on every summary: the dates are Stripe's booking
dates (Zuflussprinzip, § 11 EStG – with the tax adviser if unsure).

**Kleinunternehmer status.** Gesamtumsatz = net Umsatzerlöse (Leistungen)
only, support excluded. The year to date and the previous calendar year are
compared with the limits of § 19 Abs. 1 UStG (from 2025):

| Check | Limit | Texts (below / approaching ≥ 80 % / exceeded) |
|---|---|---|
| previous year | 25,000 € | exceeded: the rule no longer applies in the current year |
| current year | 25,000 € | exceeded: "im nächsten Jahr keine Kleinunternehmerregelung mehr" |
| current year | 100,000 € | "Ab dem Umsatz, mit dem die Grenze überschritten wird, ist Umsatzsteuer fällig" |

followed by one neutral sentence recommending the tax adviser. The previous
year is read from Stripe like any period (an empty year counts as 0 €).

## Monthly job (live keys only)

- The worker runs every hour. On or after the 1st of a month (Berlin) it
  makes the report of every month since the last run, oldest first: at most
  the last 12 months; without any run yet, only the previous month. Each
  month **once** (`books_runs`).
- Only with a **live** key (`rk_live_…`). With a test key the page computes
  everything live from the test account, but nothing is stored, sent or
  noted, and stored reports of the other mode are ignored (every row
  carries `mode`; the page says how many were ignored).
- Everything is read from Stripe first (the month, the year to date and the
  previous year). Only then, in one transaction: the journal (gzip) and the
  figures go into `books_reports`, the run into `books_runs`, and a system
  mail into the mailbox of the account with the **owner** role (exactly
  one; `store.Owner`): subject "Buchhaltung <Monat Jahr>", a plain-text
  summary with the Kleinunternehmer status, attachments
  `buchungsjournal-YYYY-MM.csv` and `zusammenfassung-YYYY-01-bis-MM.csv`
  (the year to date). Audited `books.report`.
- Stripe down (or no owner): nothing is stored or sent, the error is
  logged, the next try is the next day. Never half a report. After 3
  failing days in a row the owner gets one system mail "Buchhaltung:
  Bericht fehlgeschlagen" (which month, no figures); the streak is the
  setting `books.failures`.
- **Thresholds, daily.** Once a day the running year, the running month
  included, is compared with the limits (from 100,000 € on, VAT is due
  from the sale that crosses the limit, so month end is too late). When the
  year to date first reaches 80 % of 100,000 €, passes 100,000 € or passes
  25,000 €, the owner alone gets a short system mail "Buchhaltung: Hinweis
  zur Kleinunternehmergrenze" with the figures, once per threshold and
  year (`books_alerts`), in the same transaction pattern. The monthly
  report checks too. **No admin alert** is raised: the other
  administrators never see a threshold, a year or a figure.
- Stripe calls stay low: finished months are cached in memory for good
  (they never change), the running month for 5 minutes; concurrent reads
  of one month share one read; the product behind a charge, refund or
  dispute is cached across requests (LRU, 5,000 entries). A page view or
  the daily check therefore reads at most the running month's new
  transactions again.

## Admin page (`/admin/books`, owner only)

Month (the last 24) or year (the last 11); the summary (with the year to
date for a month), the Kleinunternehmer status with meters, the notes, and
the downloads. Routes, all `store.PermOwner` (admins, moderators and support
get 403):

| Route | |
|---|---|
| `GET /api/admin/books` | configured, mode, problems, the stored months, the last run |
| `GET /api/admin/books/report?period=YYYY-MM\|YYYY` | summary, year to date, Kleinunternehmer status |
| `GET /api/admin/books/journal.csv?period=…` | the journal; audited `books.export` |
| `GET /api/admin/books/summary.csv?period=…` | the summary with status and notes; audited `books.export` |

A month that has not begun is refused (400 `invalid_period`); Stripe
unreachable answers 502 `stripe_unavailable`. A request another site
started (`Sec-Fetch-Site: cross-site` or `same-site`) answers 403
`cross_site`, so a link elsewhere cannot make the owner's browser export
(the page's own download links send `same-origin`).

## Tables and retention

Migrations `0001_init.sql`, `0002_mode.sql` (adds `mode TEXT NOT NULL
DEFAULT 'live'` to all three tables; older rows were made with the live
key).

| Table | Content | Kept |
|---|---|---|
| `books_runs (month PK, created_at, summary, mode)` | months the job finished | as `books_reports` |
| `books_reports (month PK, journal BLOB gzip, summary JSON, created_at, mode)` | the journal and figures of each reported month | see below |
| `books_alerts (year, threshold, created_at, mode)` | thresholds already told to the owner | see below |

Retention: a row goes once **ten years after the end of the calendar year it
was made in** (Aufzeichnungen, § 147 Abs. 3, 4 AO) **plus one year** are
over, as a margin for the Ablaufhemmung (§ 147 Abs. 3 S. 5 AO: not before
the assessment period has ended). The margin is a cautious choice, not
legal certainty: **the tax adviser should confirm it** (and say when a
longer hold applies, e.g. during an audit). The prune runs hourly, with or
without a key.

The rows are not sealed (docs/E2EE.md, "Bookkeeping") and are in the
database backups like everything else.

## What it does not do

- No ELSTER filing, no VAT return, no EÜR form: it prepares figures, the
  owner or the tax adviser files.
- No bank account, no expenses outside Stripe (hosting, domains, …), no
  cash: only what is in the Stripe balance.
- No tax advice. Whether an amount is turnover, when it counts, and whether
  the Kleinunternehmer rule applies is the tax adviser's call; the texts are
  neutral hints.
- No writes to Stripe, ever (read-only key).
