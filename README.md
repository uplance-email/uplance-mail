# Uplance Mail

A multi-tenant mail server with webmail in one Go binary: SMTP (inbound and submission), IMAP, CalDAV/CardDAV,
custom domains with DKIM/DMARC/MTA-STS, end-to-end encryption in the browser (OpenPGP), an admin panel and
encrypted off-site backups. The web app (React + Vite) is embedded in the binary. It runs the hosted service at
[uplance.email](https://uplance.email).

## Documentation

| | |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | packages, seams, conventions |
| [docs/E2EE.md](docs/E2EE.md) | encryption and threat model |
| [docs/DEPLOY.md](docs/DEPLOY.md) | production with Docker Compose behind a reverse proxy |
| [docs/RAMOS.md](docs/RAMOS.md) | production on a RAM-only host with an encrypted data volume |
| [docs/BACKUP.md](docs/BACKUP.md) | encrypted backups and restore |
| [docs/BULK.md](docs/BULK.md), [docs/BILLING.md](docs/BILLING.md), [docs/TEAM.md](docs/TEAM.md), [docs/TWO_FACTOR.md](docs/TWO_FACTOR.md), [docs/BOOKS.md](docs/BOOKS.md) | single features |

## Development

Needs Go (version in `go.mod`) and Node.js 24.

```powershell
./scripts/dev.ps1          # builds web + server, seeds test@uplance.test, serves on http://127.0.0.1:8025
```

Or by hand:

```sh
cd web && npm install && npm run build && cd ..   # builds the SPA into internal/webui/dist
go build ./cmd/uplancemail
UPLANCEMAIL_ENV=dev UPLANCEMAIL_DATA_DIR=.dev/data UPLANCEMAIL_HOSTNAME=localhost ./uplancemail serve
go test ./...
```

`UPLANCEMAIL_ENV` must be set for `serve`: `dev` (loopback only, unprivileged ports, self-signed TLS, IMAP login
without TLS, no captcha) or `prod`. The server refuses to start without it, so an unconfigured binary never runs
with the development conveniences.

## Self-hosting

Self-hosting works: the same code runs the hosted service, the Docker image and the RAM-only host are documented
above, and the signed releases on GitHub can be used as they are. It is not yet a polished self-hosted product:
some texts still describe the hosted service, configuration names and APIs may change between releases, and there
is no support beyond the issue tracker. Read docs/E2EE.md before you run it for other people.

## Licence

Copyright (C) 2026 Marius Erik Kinzler

Uplance Mail is free software: you can redistribute it and/or modify it under the terms of the
**GNU Affero General Public License, version 3 or (at your option) any later version** (AGPL-3.0-or-later).
See [LICENSE](LICENSE). It comes without any warranty.

The AGPL applies to the network service too: if you run a modified version for others, you must offer them its
source code. The app links to its source on the /licenses page and next to the version on the home page
(`SOURCE_URL` in `web/src/lib/brand.ts`); point it at your modified source.

The web app in `web/` is also published under the GPL-3.0 as part of the desktop app; both licences come from the
same copyright holder, and GPLv3 section 13 allows combining it with AGPLv3 code.

Third-party components keep their own licences: the vendored IMAP server in `internal/third_party/goimap` (MIT, see
its `LICENSE` and `README.md`), the fonts (SIL OFL 1.1, `LICENSE.txt` next to them) and the Go and npm dependencies.
The app lists every shipped component with its licence text on /licenses.
