# Deploying Uplance Mail with Docker

Two ways to run Uplance Mail in production: this one (Docker Compose behind a reverse proxy) and the RAM-only host
(docs/RAMOS.md: no Docker, native HTTPS, encrypted volume). Both run the same binary.

In this guide `mail.example.com` is the mail server's host name (`UPLANCEMAIL_HOSTNAME`, MX target, PTR of the
server's address), `https://mail.example.com` the web app (`UPLANCEMAIL_PUBLIC_URL`; it may be another host, see
section 9), `example.com` a domain whose mail the server handles and `<server-ip>` the host's public IPv4 address.

```
Internet ──80/443──▶ reverse proxy (Caddy, Traefik, …) ──HTTP──▶ uplancemail:8080   web UI, API, autoconfig, MTA-STS
Internet ──25/465/587/143/993 (IPv4, DNAT)────────────────────▶ uplancemail        SMTP/IMAP, our TLS (tls-mode acme)
uplancemail ──DNS──▶ unbound (sidecar, recursive) ──▶ authoritative servers / DNSBLs
uplancemail ──HTTPS──▶ Let's Encrypt (HTTP-01 through the proxy, or DNS-01 via Cloudflare)
```

Files: `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `deploy/.env.example`, `scripts/build-image.ps1`,
`scripts/build-linux.ps1`.

## 1. Build

Pick one:

- **Build from the repository.** `docker compose up -d --build` with a filled-in `.env` next to the compose file,
  or a platform that builds compose stacks from Git (e.g. Coolify: build pack *Docker Compose*, base directory `/`,
  compose file `/docker-compose.yml`; give the `uplancemail` service its web domain with port 8080).
- **Prebuilt images.** `./scripts/build-image.ps1 -Registry ghcr.io/<org> -Tag <tag> -Push` (needs Docker
  with buildx), then replace the `build:` block in `docker-compose.yml` by `image: ghcr.io/<org>/uplancemail:<tag>`.
- **Binary only** (smoke test, no Docker): `./scripts/build-linux.ps1` → `bin/uplancemail-linux-amd64`
  (static, CGO off, web UI embedded). Set `UPLANCEMAIL_ENV=prod` (or `dev` for a local test) when you run it: the
  binary refuses to start without it.

The image: `node:24-alpine` builds the SPA, `golang:1.27-alpine` a static `linux/amd64` binary
(`CGO_ENABLED=0`, `-trimpath -s -w`), runtime `alpine:3.22` with `ca-certificates`, `tzdata` and the
`sqlite3` CLI (backups). It runs as **uid 10001, not root** and sets `UPLANCEMAIL_ENV=prod`. Binding ports < 1024
works because Docker (≥ 20.10) sets `net.ipv4.ip_unprivileged_port_start=0` in every container with its own network
namespace; the compose file sets the sysctl explicitly as well. We deliberately do not use `setcap`: file
capabilities make `exec` fail when the capability is dropped and are ignored under `no-new-privileges`, while the
sysctl works with `cap_drop: ALL` + `no-new-privileges` (both set in the compose file). If a very old Docker
refuses the sysctl, remove it and add `user: "0:0"` (root in the container; last resort).
`HEALTHCHECK` polls `GET /api/health`; `VOLUME /data`.

## 2. Environment

All variables are listed with defaults in `deploy/.env.example` and referenced in the compose file (empty =
built-in default). The ones you must set:

| Variable | Value |
|---|---|
| `UPLANCEMAIL_HOSTNAME` | `mail.example.com` (banner, HELO, certificate CN; must equal the PTR) |
| `UPLANCEMAIL_PUBLIC_URL` | `https://mail.example.com` (or the web app's own host, section 9) |
| `UPLANCEMAIL_TLS_MODE` | `acme` (prod refuses `selfsigned` and `UPLANCEMAIL_OFFLINE=1`; `acme` serves a self-signed stand-in only until its first certificate) |
| `UPLANCEMAIL_TRUSTED_PROXIES` | required (compose refuses to start without it): the exact subnet of the network the proxy shares with the app, never all of 10/8 or 172.16/12: `docker network inspect <network> --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'`. The app's own default is loopback only, so without it every web client would appear as the proxy (login/signup rate limits, audit log). Port 8080 is not published, so only containers on that network can reach it. |
| `UPLANCEMAIL_ACME_EMAIL` | e.g. `postmaster@example.com` (ACME account contact) |
| `UPLANCEMAIL_ACME_DOMAINS` | extra SANs, e.g. `mta-sts.example.com,autoconfig.example.com` |
| `UPLANCEMAIL_ACME_CHALLENGE` | `http-01` (default in the compose file) or `dns-01` (section 3) |
| `UPLANCEMAIL_ACME_STAGING` | `1` for the first run, then `0` |
| `UPLANCEMAIL_INBOUND_DNS_SERVER` | `unbound:53` (default in the compose file) |
| `UPLANCEMAIL_DOMAINS_MTA_STS_MODE` | `testing` first, `enforce` after a clean week |
| `UPLANCEMAIL_OUTBOUND_IP_MODE` | `ipv4` (default in the compose file; the container has no IPv6) |

Sign-up protection: set `UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY` and `_SECRET` (Cloudflare Turnstile) before you open
sign-up to the public, **and** `UPLANCEMAIL_CAPTCHA_HOST` (e.g. `captcha.example.com`). Turnstile's script runs only
on that origin of its own, in a frame of the sign-up page (`internal/accounts/captcha.go`), never in the web app's
origin, which holds the password and the keys. In production a Turnstile secret without a captcha host keeps public
sign-up **closed** and the start logs `public sign-up is disabled: production serves the captcha only from an origin
of its own` (development falls back to the old inline mode). Before you set it:

- **DNS**: `captcha.example.com` A (and AAAA if the host has IPv6) → the same address as the web app.
- **Certificate**: with native HTTPS and ACME (docs/RAMOS.md) the server adds the captcha host to its certificate by
  itself; also list it in `UPLANCEMAIL_ACME_DOMAINS` so every order contains it. Behind a reverse proxy, route
  `Host(captcha.example.com)` to the same backend (port 8080) and give it a certificate there.
- **Turnstile**: add `captcha.example.com` to the site key's host names in the Cloudflare dashboard (the widget now
  runs on that host).
- **Check**: `curl -sI https://captcha.example.com/turnstile` → 200 with
  `Content-Security-Policy: … frame-ancestors https://mail.example.com`; anything else on that host is a 404; the
  sign-up page shows the captcha in a frame.
- **Onion service**: with `UPLANCEMAIL_ONION_HOST` set, `http://<onion>` may frame the captcha too
  (`frame-ancestors` lists both), so sign-up and booking pages work over Tor; the page posts the token only to the
  origin that framed it, if it is one of these. Tor Browser loads the captcha host itself over Tor (clearnet), so
  Turnstile may show its harder checks there. The former web hosts (`UPLANCEMAIL_WEB_REDIRECT_FROM`) redirect every
  page load to the public URL and never frame it.
- **Booking pages** (`/book/<slug>`) frame the same captcha page; nothing else to configure.
- **Form binding**: the widget is rendered with an action per form (`signup`, `booking`); siteverify must answer that
  action and the captcha host's name, so a token solved for one form or on another host is refused.

Testing locally (development mode, `-env dev`), two ways:

- **Cloudflare's test keys**: site key `1x00000000000000000000AA` (always passes; `2x…` always fails, `3x…` forces an
  interactive check) with secret `1x0000000000000000000000000000000AA` (passes; `2x…AA` fails, `3x…AA` answers "token
  already spent"). Their siteverify answers carry no action and the host name `example.com`, so the action and host
  checks are skipped for exactly these test secrets, and only in development; production never accepts them.
- **`UPLANCEMAIL_OFFLINE=1`** with any secret: no request to Cloudflare at all; a non-empty token passes and the
  token `fail` is refused (what the Go tests use). Without a secret, development runs without a human check.

The captcha host must not be the web app's host, the mail host or a `UPLANCEMAIL_WEB_REDIRECT_FROM` host (refused).

HSTS: every HTTPS answer carries `Strict-Transport-Security: max-age=31536000`. `UPLANCEMAIL_HSTS_INCLUDE_SUBDOMAINS=1`
adds `includeSubDomains` on the public URL's host only (never on the mail host or the redirect hosts). Set it only
when that host's domain belongs to the web app alone and every subdomain of it serves HTTPS (pay, captcha, mta-sts,
openpgpkey, autoconfig, …): browsers then refuse plain HTTP on all of them for a year. Leave it off for a domain that
other services share. No `preload`.

## 3. Certificates for the mail ports (`tls-mode acme`)

`internal/acme` obtains **one** certificate for `UPLANCEMAIL_HOSTNAME` + `UPLANCEMAIL_ACME_DOMAINS` from
Let's Encrypt with lego and serves it to SMTP STARTTLS, 465, 587, 143 and 993 through
`tls.Config.GetCertificate`: renewals are hot-swapped, no restart. Until the first issuance (and whenever
`UPLANCEMAIL_OFFLINE=1`) a self-signed certificate for the same names is served.

- Storage: `/data/acme/<ca host>/` – `account.key`, `account.json`, `cert.pem` (chain), `cert.key`,
  `state.json` (retry state). Staging and production live in different directories and never mix.
- Renewal: checked at least every 12 h; renewed when less than 30 days (`UPLANCEMAIL_ACME_RENEW_BEFORE`)
  or a third of the lifetime is left (so short-lived certificates work too).
- Failures back off 2 m, 10 m, 30 m, 1 h, 3 h, 6 h, then every 12 h (at most 4 attempts in the first hour,
  below Let's Encrypt's 5 failed validations per name and hour). `rateLimited` answers wait at least their
  `Retry-After`, minimum 1 h. The state survives restarts, so a crash loop cannot hammer the CA.
- Logs: `acme: requesting certificate`, `acme: certificate installed` (names, notAfter),
  `acme: certificate request failed` (error, retryIn).

**First run:** set `UPLANCEMAIL_ACME_STAGING=1`, deploy, wait for `certificate installed`
(issuer "(STAGING) ..."), then set `0` and redeploy. The production certificate is requested at once
because the production directory is still empty.

### Choosing the ACME challenge

- **HTTP-01 (default).** Our server answers `GET /.well-known/acme-challenge/{token}` (public route, registered only
  in `tls-mode acme`). The reverse proxy must forward that path for the mail host names to the app on port 80
  without answering it itself. Caddy does this when the host is routed to the app. Traefik with its own
  `httpChallenge` resolver registers an internal router for that path with maximum priority and answers every
  challenge itself (404 for tokens it does not know); switch Traefik's resolver to `tlsChallenge` first, or use
  DNS-01. Test: `curl -i http://mail.example.com/.well-known/acme-challenge/x` must return our JSON 404
  (`{"error":{"code":"not_found",...}}`), not the proxy's plain `404 page not found`.
- **DNS-01 via Cloudflare.** No dependency on the proxy; works before a cutover (while another server still owns
  the ports) and for any later SAN. Set `UPLANCEMAIL_ACME_CHALLENGE=dns-01` and `UPLANCEMAIL_ACME_CF_API_TOKEN`:
  Cloudflare dashboard → My Profile → API Tokens → Create Token → "Edit zone DNS" template; permissions
  *Zone · Zone · Read* and *Zone · DNS · Edit*; zone resources: the zones of every name on the certificate. Keep the
  token in the platform's secret store.
- **Fallback:** `UPLANCEMAIL_TLS_MODE=files` with `UPLANCEMAIL_TLS_CERT/KEY` pointing at a certificate obtained
  elsewhere (reloaded within a minute when the files change).

## 4. Volumes and backups

One named volume, `uplancemail-data` → `/data` (host path `/var/lib/docker/volumes/<name>/_data`; some platforms
prefix the name). Contents:

| Path | What |
|---|---|
| `/data/uplancemail.db` (+ `-wal`, `-shm`) | SQLite: users, domains, DKIM keys, mailboxes, message index, queue, settings |
| `/data/blobs/` | message bodies, content-addressed, immutable, one file per distinct message |
| `/data/tmp/` | staging area, not needed in backups |
| `/data/acme/` | ACME account and certificates (re-obtainable, but back it up to avoid rate limits) |

Use the built-in encrypted off-site backups (docs/BACKUP.md). Never copy the live `.db` file with `cp`/`rsync`
while the server runs. If you back up by hand, use SQLite's online backup, then the blobs right after it (blobs are
immutable; only a message deleted between the two steps could be missing):

```sh
# inside the container (e.g. a daily scheduled task at 03:15)
mkdir -p /data/backup && sqlite3 /data/uplancemail.db ".backup '/data/backup/uplancemail-$(date +%F).db'" \
  && find /data/backup -name 'uplancemail-*.db' -mtime +7 -delete
# on the host, off-site (restic/borg/rclone), excluding the WAL and tmp:
restic backup /var/lib/docker/volumes/<volume>/_data --exclude '*/tmp' --exclude '*.db-wal' --exclude '*.db-shm' --exclude '*/uplancemail.db'
```

Restore: stop the container, put the backup copy in place as `/data/uplancemail.db` (delete stale
`-wal`/`-shm`), restore `blobs/` and `acme/`, start. Files must belong to uid 10001
(`chown -R 10001:10001 <volume>/_data`). Test a restore once on a scratch host.

## 5. Real client IPs on the mail ports

Inbound's trusted networks, per-IP connection limits, greylisting and DNSBL checks all key on the client
IP, so every connection must show its real source address.

**Bridge network + ports published on IPv4 (`"0.0.0.0:25:25"` …) + no AAAA for the mail host name.**
With Docker's default iptables backend, published ports are DNAT rules: external IPv4 clients keep their
source address. `docker-proxy` (the userland proxy) only carries hairpin traffic (from the host or other
containers to the public IP), which then shows the bridge gateway – harmless (gateway is not in the trusted
networks; default trusted = loopback only). The trap is IPv6: a bare `"25:25"` also listens on `[::]:25`
through `docker-proxy`, and every IPv6 client would appear as the gateway (one shared rate-limit bucket, no
DNSBL since the address is private). Binding to `0.0.0.0` avoids that. If you want IPv6 later: enable IPv6
on the compose network (`enable_ipv6: true` + a ULA subnet; Docker ≥ 27 then DNATs IPv6 too), publish
`"[::]:25:25"`, add AAAA + IPv6 PTR, and set `UPLANCEMAIL_OUTBOUND_IP_MODE=prefer-ipv4`.

Host networking (`network_mode: host`) would also preserve IPs but breaks the proxy's container routing and the
`unbound` service name; not used. Do not change the host-wide `userland-proxy` setting.

The host side of every mail port comes from `UM_PORT_*` (e.g. `UM_PORT_SMTP=10025`), so the stack can run next to
another mail server on spare ports for testing and move to the real ports at the cutover.

**Verify after deploy:** from an outside machine `swaks --server mail.example.com --to postmaster@example.com`
(or `openssl s_client -starttls smtp -connect mail.example.com:25`), then check the container log: the
`smtpin` connection line must show that machine's public IP, not `172.x.0.1`. `ss -ltnp | grep -E ':(25|993) '`
on the host should list `docker-proxy` only for `0.0.0.0` (that is normal; it is the hairpin path).

## 6. DNS

Mail host names must be **DNS only** at a proxying DNS provider (Cloudflare's proxy does not carry SMTP/IMAP).
Get the DKIM value per domain from `uplancemail domain add <name>` (prints MX, SPF and DKIM records) or later
from the web UI (Domains → domain → DNS, which runs `GET /api/domains/{id}/dns`; it also shows the exact
MTA-STS id). Selector: `uplance1` for a new key; keys imported from another server keep their own selector
(`uplancemail domain list` shows the active one per domain).

```sh
docker exec -it <uplancemail container> uplancemail domain add example.com
docker exec -it <uplancemail container> uplancemail user add you@example.com -admin -name "You"   # prints a setup link: open it to choose the password
```

| Name | Type | Value | Notes |
|---|---|---|---|
| `mail.example.com` | A | `<server-ip>` | DNS only. No AAAA (section 5). |
| `example.com` | MX | `10 mail.example.com` | |
| `example.com` | TXT | `v=spf1 a:mail.example.com -all` | Merge other senders (newsletters, payment provider …) as `include:` before `-all`. One SPF record only. |
| `mail.example.com` | TXT | `v=spf1 a -all` | SPF for the HELO name (receivers check it for bounces / null sender). |
| `uplance1._domainkey.example.com` | TXT | `v=DKIM1; k=rsa; p=…` | From `domain add` / web UI. |
| `_dmarc.example.com` | TXT | `v=DMARC1; p=none; rua=mailto:postmaster@example.com` | After a clean week: `p=quarantine` (the web UI suggests it), later `p=reject`. |
| `_mta-sts.example.com` | TXT | `v=STSv1; id=<id from the web UI>` | The id follows the policy (see below); the DNS page shows the current one. |
| `mta-sts.example.com` | CNAME | `mail.example.com` | DNS only; the proxy (or native HTTPS) needs a certificate for it; we serve `/.well-known/mta-sts.txt`. |
| `_smtp._tls.example.com` | TXT | `v=TLSRPTv1; rua=mailto:dmarc-reports@example.com` | The DMARC report mailbox also parses TLS reports. |
| `autoconfig.example.com` | CNAME | `mail.example.com` | Thunderbird & co. |
| `autodiscover.example.com` | CNAME | `mail.example.com` | Outlook. |
| `_autodiscover._tcp.example.com` | SRV | `0 0 443 mail.example.com` | Outlook fallback. |
| `_submissions._tcp.example.com` | SRV | `0 1 465 mail.example.com` | RFC 6186/8314 |
| `_submission._tcp.example.com` | SRV | `0 1 587 mail.example.com` | |
| `_imaps._tcp.example.com` | SRV | `0 1 993 mail.example.com` | |
| `_imap._tcp.example.com` | SRV | `0 1 143 mail.example.com` | |
| `example.com` | CAA | `0 issue "letsencrypt.org"` | Optional; only if no other CA issues for the zone. |
| PTR of `<server-ip>` | PTR | `mail.example.com` | At the hosting provider. |

Further domains get the same records with their own names; MX, SPF and the CNAMEs point at `mail.example.com`.

**MTA-STS, TLS-RPT, DKIM rotation.** The `_mta-sts` id is a digest of the policy we serve (Domains → Transport
security, admins), so it changes whenever the mode, the MX list or `max_age` changes; every domain's DNS page shows
the current value and flags an outdated one. Instead of a TXT record per domain, `_mta-sts.<domain>` may be a CNAME
to `_mta-sts.mail.example.com` once that name carries the current `v=STSv1; id=…` (RFC 8461 8.2). The policy is
fetched over HTTPS at `mta-sts.<domain>`: behind a reverse proxy the proxy terminates TLS, so every
`mta-sts.<domain>` (platform and customer domains) must be routed to the app and get a certificate; with native
HTTPS (`UPLANCEMAIL_HTTPS_ADDR`, tls-mode acme) the app adds those hosts to its certificate itself once their DNS
points here. `_smtp._tls.<domain>` gets `v=TLSRPTv1; rua=mailto:<DMARC report mailbox>` (or
`UPLANCEMAIL_DOMAINS_TLSRPT_RUA`); the reports appear under Admin → DMARC → TLS reports. DKIM keys are rotated per
domain on its DNS page (new selector `umYYYYMM`, publish, verify, switch; the old record stays published for the
grace period, default 7 days); imported keys keep working.

Customer (user) domains just CNAME to `mail.example.com` and do not need a certificate of their own for mail; route
their `autoconfig.`/`mta-sts.` hosts to the app in the proxy.

## 7. Moving from Poste.io or another mail server

**Days before**
1. Lower the TTL of the MX, `mail.*` A and SPF records to 300 s.
2. Deploy the stack on spare ports (`UM_PORT_*`, section 5) and with a temporary web host (e.g.
   `mail-next.example.com`); with DNS-01 the certificate can be obtained now (`UPLANCEMAIL_ACME_STAGING=1` first,
   then `0`).
3. Create the domains and users (section 6), or import them: `uplancemail import poste -source <poste data>` reads a
   Poste.io data volume (mounted read-only). Users with Poste/Dovecot passwords: `user add … -password-hash '$6$…'`
   accepts SHA512-crypt hashes, which are upgraded to argon2id on first login. Otherwise set new passwords and tell
   the users.
4. Publish the DKIM records (`uplance1` selector – does not collide with Poste's), DMARC `p=none`, TLS-RPT,
   MTA-STS in `testing`, autoconfig/autodiscover CNAMEs and SRV records. Do **not** change MX yet.
5. Back up the old server's data.
6. Test on the temporary host: web login, `GET https://mail-next.example.com/api/health`, webmail send to an external
   address.

**Cutover (≈ 10 minutes of SMTP downtime; senders retry 4xx/refused connections for days)**
1. Stop the old mail server (keep its data).
2. Move the web host names in the proxy to our app, set the real mail ports, redeploy.
3. Verify within minutes:
   - `docker ps` → uplancemail healthy, ports `0.0.0.0:25->25/tcp` …
   - `openssl s_client -starttls smtp -connect mail.example.com:25 -servername mail.example.com` →
     Let's Encrypt chain with every expected SAN; same for `:465`, `:993`, `-starttls imap -connect :143`.
   - `swaks --to you@example.com --server mail.example.com` from an outside host → delivered; log shows the
     real client IP (section 5).
   - Send from the webmail to a Gmail address → arrives, headers `spf=pass dkim=pass dmarc=pass`.
   - IMAP login from a phone (993) and SMTP submission (465/587) with an app password.
   - `curl https://mta-sts.example.com/.well-known/mta-sts.txt`, `curl https://autoconfig.example.com/mail/config-v1.1.xml`.
4. Move the old mail: start the old server again with only IMAP on a loopback port (e.g. `127.0.0.1:10993:993`, no
   25) and run `imapsync` per mailbox into ours (`--host1 127.0.0.1 --port1 10993 --ssl1 --host2 mail.example.com
   --port2 993 --ssl2`), then stop it for good.

**Rollback** (any time during the first days): stop our stack, start the old server (its data is untouched),
route the web hosts back. Our DKIM/MTA-STS records are harmless (switch MTA-STS to `testing` or bump the id if it
was set to `enforce`). Mail received by us in the meantime: `imapsync` it back. Keep the old data for at least 30
days.

## 8. Post-deploy checks

- **mail-tester.com:** send a normal message from the webmail to the address it shows; aim for 10/10
  (SPF, DKIM, DMARC, PTR = HELO, not listed).
- **Gmail:** "Show original" → SPF PASS (`mail.example.com` / `<server-ip>`), DKIM PASS (`d=example.com`,
  `s=uplance1`), DMARC PASS, and "TLS" in the Received line.
- **Outlook.com:** message source → `Authentication-Results: spf=pass … dkim=pass … dmarc=pass`.
  If it lands in Junk at first, register the IP at Microsoft SNDS/JMRP; Gmail: Postmaster Tools.
- **Inbound:** reply from Gmail and Outlook to `you@example.com`; check `Authentication-Results` added by us.
- **IMAP from a phone:** iOS via the configuration profile (Settings → Connect your apps → `/api/domains/mobileconfig`)
  or manual 993/465; Android/Thunderbird via autoconfig (only e-mail + password entered).
- **TLS/MTA-STS:** internet.nl "Test your email", checktls.com, or `https://mxtoolbox.com/mta-sts.aspx`. TLS-RPT
  reports start arriving within a day; after a clean week set `UPLANCEMAIL_DOMAINS_MTA_STS_MODE=enforce`, bump the
  `_mta-sts` id and DMARC to `p=quarantine`.
- **DNSBL resolver:** `docker exec <uplancemail> nslookup 2.0.0.127.zen.spamhaus.org unbound` must return
  `127.0.0.2`/`.4`/`.10` – `127.255.255.254` means the query came through a public resolver. Spamhaus' free
  mirrors are for low-volume, non-commercial use; register a free Data Query Service key if the volume grows.
- **Certificate renewal:** `docker exec <uplancemail> ls -l /data/acme/acme-v02.api.letsencrypt.org/` and the
  `acme:` log lines; there is no restart needed when it renews (~30 days before expiry).
- **Health:** an external monitor on `https://<web host>/api/health` and TCP 25; alert on unhealthy/stopped.

## 9. Web app on its own domain

The web app can live on another host than the mail server, e.g. `https://webmail.example.org` while
`mail.example.com` stays the **mail server** (`UPLANCEMAIL_HOSTNAME`, MX of every domain, IMAP/SMTP host, PTR, DANE,
MTA-STS). Moving an existing installation there forwards browser page loads from the old host.

### What the code does

- `UPLANCEMAIL_WEB_REDIRECT_FROM=mail.example.com` (comma-separated former web hosts): on each of them, GET/HEAD
  requests the web app would answer with its page get `308` to `UPLANCEMAIL_PUBLIC_URL` + same path and query.
  Not redirected: `/api/*` (payment webhooks, mail apps, open tabs), DAV, everything under `/.well-known/` (ACME,
  MTA-STS, WKD, autoconfig, `webauthn`, `security.txt`), `/autodiscover`, `/mail/config-v1.1.xml`, the built assets,
  and `/login?legacy=1` (one sign-in on the old address, see passkeys). Unset = no redirect (the default).
- With the redirect set, the CNAME target customers are told for `mta-sts.`/`autoconfig.`/`autodiscover.` defaults
  to the first redirect host (`UPLANCEMAIL_DOMAINS_WEB_HOST` still wins).
- Certificate (native HTTPS + ACME): the public URL host and the redirect hosts are added automatically as extra
  names; the pay host is added by billing; `mta-sts.<domain>` (domains module) and `openpgpkey.<domain>` (wkd
  module) are added once the domain is verified here and their DNS check sees them pointing at us. Extra names that
  fail are retried a day later, so put the web names into `UPLANCEMAIL_ACME_DOMAINS` too: then every order contains
  them.
- Passkeys are bound to the host they were made on (`rp_id` per passkey). On the public host the server also
  accepts the passkeys of each redirect host with the public origin (WebAuthn Related Origin Requests;
  `https://<redirect host>/.well-known/webauthn` answers `{"origins":["<public URL>"]}`). One way only: a redirect
  host takes no passkeys of the public host or of another redirect host, and no subdomain origin is accepted. Works
  in Chrome/Edge 128+ and Safari 18+. The sign-in page has one button per redirect host. New passkeys are made for
  the public host only: on a redirect host registering one is refused with `400 passkey_register_public_host`.
- `UPLANCEMAIL_DOMAINS_PAIRED=example.com:example.org` pairs two address domains: the store enforces it inside every
  write (sign-up, mailboxes made by domain administrators, the admin panel, the CLI): a name taken on one domain is
  taken on both, catch-alls are refused on paired domains, and a new account gets both addresses (second mailbox
  address + identity: web sign-in, IMAP/SMTP login, From address). Prelogin, login limits and backoff treat
  `name@example.com` and `name@example.org` as one login. The backfill gives existing accounts their partner
  address and copies the role names.

Leave `UPLANCEMAIL_AUTH_WEB_HOSTS` unset (its default lists the hostname, the public URL host and the ACME
names). The redirect hosts are relying parties in any case, so their passkeys keep working; they only sign in,
they never register new passkeys.

### Order of steps for a paired domain

The pairing must be active **before** the new domain exists here, and sign-up on it opens only after the
backfill: otherwise someone could take `name@example.org` before the owner of `name@example.com` gets it.
The server enforces the second part (sign-up on the newer domain of a pair cannot be opened, and is not
offered, until a real backfill has completed); the first part is this order.

1. **Backup** (`uplancemail backup run`).
2. **Pairing first**: add `UPLANCEMAIL_DOMAINS_PAIRED=example.com:example.org` to the env and restart, with
   everything else still as before.
3. **Add the domain, sign-up closed**: Admin → Domains → add the platform domain `example.org` with "open for
   sign-up" off (the default). CLI alternative: `uplancemail domain add example.org` (no `-signup-open`). Publish
   its DKIM TXT and `_mta-sts` TXT; wait until the domain is verified and its DNS check is green.
4. **Backfill** (owner only): Admin → Domains → paired address domains → dry run, read the counts and the skipped
   names, then create the addresses. CLI alternative: `uplancemail domain pair-backfill -dry-run`, then without
   `-dry-run`. The API writes only with an explicit `"dryRun": false`. Audited and safe to repeat. Names whose
   partner already has another destination are listed as skipped.
5. **Open sign-up** on the new domain (the switch in Admin → Domains), now that the backfill is done.
6. **External services**: add the new host to the payment provider's payment method domains, the Discord OAuth
   redirects, the Turnstile site key's host names, and re-register the Telegram webhook (Admin → News).
7. **Switch the web address**: set `UPLANCEMAIL_PUBLIC_URL`, `UPLANCEMAIL_WEB_REDIRECT_FROM`, the pay host and the
   ACME names, and restart. Watch the `acme:` log until the certificate with the new names is issued.
8. **Check**: `curl -sI https://mail.example.com/login` → `308` to the new host (with `Strict-Transport-Security`);
   `curl -s https://mail.example.com/.well-known/webauthn` → `{"origins":["https://webmail.example.org"]}`;
   `curl -s https://mail.example.com/api/health` → 200 (no redirect); the new host loads and signs in.

What users notice: sessions are per host, so everyone signs in once on the new address; push notifications are
per browser origin and must be turned on again; mail apps change nothing.
