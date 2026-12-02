# go-imap `imapserver`, patched

A copy of the server half of [github.com/emersion/go-imap](https://github.com/emersion/go-imap)
**v2.0.0-beta.9** (commit `99eeae5b37d84f322b5f7b9b42bd95c92a0eaab1`, also the
head of the upstream `v2` branch when this copy was made), under its MIT
licence (`LICENSE`).

It exists because upstream's `imapserver` cannot parse the CONDSTORE, QRESYNC
and QUOTA commands and has no way to plug them in from outside. Only
`internal/imap` uses it. Everything else of go-imap (the `imap` types,
`imapclient` in tests) is still the upstream module from `go.mod`.

## What was copied

| here | upstream |
| --- | --- |
| `imapserver/` | `imapserver/` (without `imapmemserver/`) |
| `internal/` | `internal/` (`internal.go`, `sasl.go`, `acl.go`) |
| `internal/imapwire/`, `internal/imapnum/`, `internal/utf7/` | same paths |

The `internal` packages had to come along because Go does not let another
module import them. They are unchanged apart from import paths.
`imapwire` casts `imapnum.Set` to `imap.SeqSet`/`imap.UIDSet` with `unsafe`,
exactly as upstream does; that relies on the copied `imapnum.Range` having the
layout of upstream's, so keep the copy and the `go.mod` version in step.

## Changes

Mechanical, in every file: import paths rewritten to
`uplancemail/internal/third_party/goimap/...`, `gofmt` import order.
`imapserver/message.go`: keyed fields in `gomessage.Header{...}` /
`mail.Header{...}` literals (`go vet`).

New files:

- `imapserver/condstore.go` — CONDSTORE and QRESYNC (RFC 7162):
  `SessionCondStore`, `SessionQResync`, `QResyncOptions`; parsers for the
  SELECT/EXAMINE parameters, the FETCH and STORE modifiers and the `MODSEQ`
  search key; `FetchResponseWriter.WriteModSeq`,
  `FetchWriter.UnchangedSince` / `SetModified` / `WriteVanishedEarlier`,
  `UpdateWriter.WriteMessageFlagsModSeq`, and `WriteVanished` on
  `UpdateWriter`, `ExpungeWriter` and `MoveWriter`.
- `imapserver/quota.go` — QUOTA (RFC 9208) without QUOTASET: `SessionQuota`,
  `GETQUOTA`, `GETQUOTAROOT`; `SETQUOTA` answers `NO [NOPERM]`.

Changed upstream files:

- `conn.go` — dispatch of `GETQUOTA`/`GETQUOTAROOT`/`SETQUOTA`; the tagged OK
  can carry a response code (`MODIFIED`, and `HIGHESTMODSEQ` after a command
  which wrote `VANISHED`).
- `capability.go` — advertises `CONDSTORE`, `QRESYNC`, `QUOTA` and the
  `QUOTA=RES-*` capabilities when they are in `Options.Caps` and the session
  implements the matching interface.
- `enable.go` — `ENABLE CONDSTORE` / `ENABLE QRESYNC`.
- `select.go` — `(CONDSTORE)` and `(QRESYNC (...))` parameters; `* OK
  [HIGHESTMODSEQ n]` on every SELECT/EXAMINE.
- `status.go`, `list.go` — the `HIGHESTMODSEQ` status item.
- `fetch.go` — the `MODSEQ` item and the `(CHANGEDSINCE n [VANISHED])`
  modifiers.
- `store.go` — the `(UNCHANGEDSINCE n)` modifier and the `MODIFIED` response
  code.
- `search.go` — the `MODSEQ` search key and `MODSEQ` in SEARCH/ESEARCH
  results.

A server which does not list the new capabilities in `Options.Caps` does not
offer any of this: the new commands, items and modifiers are answered with
BAD, as upstream answers them.

## Updating

Diff this tree against the upstream tag it was copied from, apply the diff to
the new upstream version, and bump `go.mod` to the same version. If upstream
gains CONDSTORE/QRESYNC/QUOTA support in `imapserver`, drop this copy.
