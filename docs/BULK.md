# Bulk senders: sending pools, warm-up, one-click unsubscribe

How to let a selected customer (for example a newsletter with an opt-in
list) send thousands of messages a day with good inbox placement, without
ever risking the reputation of the address that carries everybody's private
mail. Code: `internal/outbound` (`pools.go`, `unsubscribe.go`,
`sendpool/`), `internal/store/sendpolicy.go`, admin UI `/admin/pools` and
the user page's "Versand" panel.

## How it works

- **Main address.** The server's own address (`UPLANCEMAIL_HOSTNAME`,
  e.g. `mail.example.com`) sends all mail as before: private mail, forwards,
  bounces, system mail, everything from the platform domains (any domain of
  kind `platform`), and every message of a pool customer that is not pool mail.
- **Sending pools.** Named sets of extra IPv4 addresses, each with the EHLO
  name that matches its PTR, configured on the server:

  ```
  UPLANCEMAIL_OUTBOUND_POOLS=bulk=203.0.113.57/out1.mail.example.com;203.0.113.58/out2.mail.example.com
  ```

  More pools: separate them with a space or `|` (`bulk=… news=…`).
- **Which mail is pool mail.** Mail a user sends (webmail, SMTP submission)
  when all of these hold; decided once, at submission
  (`outbound_messages.pool`):
  1. the account has a pool: its own setting (user page), else its tier's
     (`/admin/tiers`); mailboxes on a customer's domain follow the domain
     owner (the paying account) unless they have their own setting;
  2. every sender domain (envelope, `From`, `Sender`) is a verified domain
     **owned by the paying account**: never a platform domain, our host
     name, or a customer domain the sender only administers or has an alias
     on;
  3. the message is **bulk mail**: it carries `List-Unsubscribe`, `List-Id`
     or `Precedence: bulk|list|junk`, or it goes to at least
     `UPLANCEMAIL_OUTBOUND_POOL_BULK_RCPTS` (20) recipients.

  Rule 3 keeps a customer's personal mail (a reply from `support@` on its
  domain, one recipient, no list headers) on the main address: it is
  low-volume 1:1 mail, it must not get an unsubscribe link (a click would
  block later replies), and it must not be trusted or count against the bulk
  limits. Newsletter software that sends one message per recipient must mark
  it (List-Unsubscribe, which Gmail and Yahoo require for bulk mail anyway,
  or `Precedence: bulk`); unmarked, it is treated as personal mail and stops
  at the normal limits.
- **Everything else the pool account sends** (its platform address, its
  hide-my-email aliases, its personal mail) goes through the main address
  with the **normal limits and normal spam scoring**: the trusted flag and
  the pool limits apply to pool mail only, so a hijacked bulk account cannot
  push its volume through the main address.
- A pool that is assigned but not configured never falls back to the main
  address: its mail waits in the queue with a temporary error.
- **One active address per pool.** The first address sends; the others are
  reserve. No round robin: spreading one sender's volume over many addresses
  is a "snowshoe" spam signal. After a block listing, switch the active
  address on `/admin/pools` (audited `outbound.pool.switch`).
- **Separate budget.** Pool mail has its own queue pass and its own
  concurrency (`UPLANCEMAIL_OUTBOUND_POOL_WORKERS`, default 5;
  `…_POOL_PER_DOMAIN`, default 2), so a big send never delays private mail.
- **IPv4 only**, from the pool address (the connection is bound to it; the
  host's source routing sends it out of its own interface) with its own
  EHLO name.

**Paid plans** (docs/BILLING.md): when an account's Business Pro subscription
ends or changes to a plan without bulk sending, billing takes its grants
back (its own pool, the trusted flag, pool limits; also those of the
mailboxes on its domains), audited `billing.bulk_cleared`, and tells the
admins.

### Limits

- **Pool limits** (user page → Versand → "Limits für Pool-Mail"): recipients
  per hour and per day of the account's pool mail, counted in a bucket of
  their own (`outbound:pool:<id>`). Empty = the same as the normal limits.
  Raise these for a bulk customer, **not** the normal limits.
- **Normal limits** (tier, or Edit on the user page) keep applying to the
  account's other mail, and pool mail never uses them up.
- The tier's "recipients per message" applies to both.
- The bounce-rate flag counts pool and normal sends together.

### Warm-up

A new address has no reputation. Each pool address has a daily cap of
recipients: `UPLANCEMAIL_OUTBOUND_POOL_WARMUP_START` (200) on its first
sending day, times `…_WARMUP_FACTOR` (1.5) for every further warm-up day,
up to `…_WARMUP_TARGET` (20,000). A past day counts as a warm-up day only if
the address sent **at least half of that day's cap**, so trickling a few
messages a day does not ramp the cap up. With the defaults and full days:
200, 300, 450, 675, 1,012, 1,518, 2,278, 3,417, 5,125, 7,688, 11,533,
17,299, then 20,000. Days are UTC days.

- **The cap is per address and shared by every customer of the pool.** One
  customer's big send can use up the day's cap; the other customers' pool
  mail (and the bulk mail of mailboxes on their domains) then waits until
  the next day too. Put customers with large or competing volumes into pools
  of their own.
- Over today's cap, pool mail is **held back, never bounced**: the
  recipients stay queued until the next UTC day (spread over its first 15
  minutes); this counts as no attempt, and the waiting time extends the
  give-up deadline (`UPLANCEMAIL_OUTBOUND_MAX_AGE`) and the "delayed" notice.
- A reserve address made active starts its own warm-up.
- `/admin/pools` shows per address: active/reserve, warm-up day, today's
  count against the cap. Counts are kept per day and address host name
  (`outbound_pool_daily`, 400 days), no recipient addresses.

### One-click unsubscribe (RFC 8058 / RFC 2369)

Pool mail without its own `List-Unsubscribe` gets, per recipient,

```
List-Unsubscribe: <https://mail.example.com/u/<token>>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
```

both covered by the DKIM signature; such mail then goes out one recipient
per SMTP transaction. Personal mail (not pool mail) never gets it.

- The token holds the paying account sealed (AES) and a keyed hash of
  (account, recipient), plus a MAC: no address and no readable account id,
  and the hash differs per sender, so two senders' links or lists cannot be
  matched.
- `POST /u/<token>` (what the provider sends; no session, no CSRF token)
  puts the recipient on the sender's suppression list; `GET` shows a small
  confirmation page (German/English) whose button does the POST, so link
  scanners unsubscribe nobody. A valid token is never refused because of the
  client's address (providers post from a few shared addresses); invalid
  tokens are limited per client, everything together by a generous global
  cap.
- The list stores only `HMAC(key, account || lowercased address)`
  (`outbound_suppressions`), never the address. Unsubscribes stay until the
  account is deleted.
- **Bounces:** a permanent refusal that says the address does not exist
  (5.1.1, 5.1.2, 5.1.10 including a null MX, 5.2.1) puts the recipient on
  the list as "undeliverable"; such entries expire after 12 months. Policy,
  reputation, content and DMARC refusals (5.7.x and the rest) do not.
- At submission, pool recipients on the list are skipped and the sender is
  told why: SMTP answers `250 … Queued as N; K recipient(s) skipped:
  unsubscribed from your mail; M recipient(s) skipped: undeliverable
  (earlier permanent bounce)` (all skipped: `550 5.1.1` with the reason),
  the web app shows it as a notice.
- **Taking an address off the list:** an administrator enters it on the
  customer's user page (Versand → "Adresse von der Liste nehmen"); it is
  hashed on the server and stored nowhere, the action is audited
  (`outbound.suppression.remove`, no address).
- If the customer's newsletter software adds its own `List-Unsubscribe`
  (recommended: it then removes the address from its own list), it is kept
  and no link of ours is added.

**The key.** `UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_SECRET`, else a key
generated at the first start and kept in the setting
`outbound.unsubscribe_secret`. Without the environment variable the key sits
in the same database as the lists: whoever has the database (or a backup)
can test whether a given address is on a list. The lists are pseudonymous,
not anonymous. The server stores a fingerprint of the key in use and
**refuses to start** when the key appears, changes or disappears (for
example the variable is set later, changed, or removed), because every
link already sent and every stored unsubscribe would stop matching. To
replace the key on purpose (it leaked), start once with
`UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_ROTATE=1`, then remove the flag; earlier
unsubscribes then no longer apply, so tell the affected customers to clean
their lists.

### Trusted senders

Per account, set by an administrator (user page, audited
`admin.user.trusted_sender`): for the account's **pool mail**, the outgoing
spam scan leaves out the bulk, campaign and new-account scores. Content
scores (phishing, malware, block-listed links), holds, rejects and the
suspension after repeated blocks all still apply, and the account's other
mail is scored like everybody's. An account with a pool should normally be
trusted, else its campaigns get held as bulk mail; the user page warns about
that. The two settings stay separate on purpose.

### Who may change what

Administrators set a customer's pool, pool limits and trusted flag, take
addresses off its list, and switch a pool's active address. For a team
member's account (support, moderator, admin), only the owner changes pool,
pool limits and flag; tier pools are the owner's too (they reach team
accounts on that tier). Nobody sets them on their own account except the
owner (docs/TEAM.md).

## Onboarding a bulk customer

1. **Own domain.** The customer adds their domain (e.g. `news.example.com`
   or their main domain) under Domains and verifies it. Pool mail is only
   possible from domains the customer's account owns.
2. **DNS.**
   - SPF: `v=spf1 include:_spf.example.com -all`. The include lists the
     main and the pool addresses (`_spf.example.com` = `v=spf1
     ip4:198.51.100.10 ip4:203.0.113.57 ip4:203.0.113.58
     ip6:2001:db8:1:2::/64 -all`). The older `a:mail.example.com` still
     works for normal mail, but the domain check warns as soon as the owner
     has a pool: those addresses are only in the include. If customers must
     keep other services in their record, merge them
     (`v=spf1 include:_spf.example.com include:… -all`, max. 10 lookups).
   - DKIM: publish the key shown in the domain's DNS view (and the Ed25519
     key if enabled). Mail is signed with the customer's own domain, so DMARC
     aligns.
   - DMARC: start with `v=DMARC1; p=none; rua=mailto:…`, move to
     `p=quarantine` after a clean week.
   - The diagnostics page checks it all, including "Bulk addresses may send"
     (SPF passes from every pool address).
3. **Account.** On the customer's user page (Admin → Users → Versand): set
   the sending pool (`bulk`), switch on "Vertrauenswürdiger Absender", and
   set the **pool limits** (e.g. 1,000 per hour / 5,000 per day). Leave the
   normal limits as they are.
4. **Newsletter software.** It must set `List-Unsubscribe` (with
   `List-Unsubscribe-Post`, or let us add ours by setting `Precedence: bulk`
   instead) so its mail counts as bulk mail; envelope sender and `From` on
   the customer's own domain.
5. **Opt-in duty.** Before the first send, the customer confirms that the
   list is opt-in (ideally double opt-in), that every mail carries a working
   unsubscribe link, and that unsubscribes are honoured at once (terms of
   use). No bought or scraped lists, no re-sending to old lists that have not
   been mailed in over a year.
6. **Ramp up.** The first days follow the warm-up caps; mail over the cap
   waits for the next day. Ask the customer to send to their most engaged
   recipients first and to spread a big list over the days of the warm-up.

## Monitoring

- **Google Postmaster Tools** (postmaster.google.com): add the customer's
  domain (and your platform domain); watch domain and IP reputation, spam rate
  (keep below 0.1 %, never above 0.3 %), authentication.
- **Microsoft SNDS** (sendersupport.olc.protection.outlook.com/snds): register
  the pool addresses (and the main address); watch the traffic light and
  complaint rate. JMRP for complaint feedback.
- **Block lists:** the diagnostics page checks the server's addresses; check
  the pool addresses with a block-list lookup after every larger send.
- **In the app:** `/admin/pools` (counts and caps), the outbound queue
  (pool mail waiting), outgoing spam (holds and suspensions), the delivery
  log, the customer's unsubscribed/undeliverable counts on their user page,
  and the DMARC reports.
- **On complaints:** take the pool away (user page) and/or suspend sending;
  if an address is listed, switch the pool to its reserve address and request
  delisting.

## Configuration

| Variable | Default | |
|---|---|---|
| `UPLANCEMAIL_OUTBOUND_POOLS` | none | `name=ip/ehlo-host;ip/ehlo-host …` (IPv4 only) |
| `UPLANCEMAIL_OUTBOUND_POOL_BULK_RCPTS` | 20 | recipients from which unmarked mail counts as bulk (0 = only marked mail) |
| `UPLANCEMAIL_OUTBOUND_POOL_WORKERS` | 5 | concurrent pool deliveries, all pools together |
| `UPLANCEMAIL_OUTBOUND_POOL_PER_DOMAIN` | 2 | concurrent pool deliveries per destination domain |
| `UPLANCEMAIL_OUTBOUND_POOL_WARMUP_START` | 200 | recipients on an address's first sending day |
| `UPLANCEMAIL_OUTBOUND_POOL_WARMUP_FACTOR` | 1.5 | growth per warm-up day (1–10) |
| `UPLANCEMAIL_OUTBOUND_POOL_WARMUP_TARGET` | 20000 | the daily cap stops growing here |
| `UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_SECRET` | generated | key of the unsubscribe links and lists (keep stable) |
| `UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_ROTATE` | false | `1` once to accept a changed key on purpose |
| `UPLANCEMAIL_DOMAINS_SPF_INCLUDE` | `_spf.<MX host without its first label>` | the include customer domains are told to publish |

`UPLANCEMAIL_PUBLIC_URL` must be set (https) for the unsubscribe links;
without it pool mail goes out without our link.
