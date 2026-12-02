// Package deps pins the third-party modules that feature packages need, so
// that go.mod/go.sum are complete before parallel work starts and nobody has
// to run `go get` or `go mod tidy` (and race on go.mod).
//
// Nothing imports this package, so it adds nothing to the binary. Once a
// feature package imports one of these for real its line here is redundant
// but harmless. Feature agents: do NOT edit go.mod/go.sum; if a module is
// truly missing, ask the core owner.
package deps

import (
	_ "blitiri.com.ar/go/spf"                               // inbound: SPF
	_ "filippo.io/age"                                      // backup: encryption
	_ "github.com/SherClockHolmes/webpush-go"               // notify: web push
	_ "github.com/emersion/go-ical"                         // dav: CalDAV
	_ "github.com/emersion/go-imap/v2"                      // imap
	_ "github.com/emersion/go-imap/v2/imapserver"           // imap
	_ "github.com/emersion/go-message/mail"                 // webmail compose, outbound DSN
	_ "github.com/emersion/go-msgauth/authres"              // inbound: Authentication-Results
	_ "github.com/emersion/go-msgauth/dkim"                 // inbound verify, outbound signing
	_ "github.com/emersion/go-msgauth/dmarc"                // inbound: DMARC
	_ "github.com/emersion/go-sasl"                         // submission + imap AUTH
	_ "github.com/emersion/go-smtp"                         // submission server, outbound client
	_ "github.com/emersion/go-vcard"                        // dav: CardDAV
	_ "github.com/emersion/go-webdav"                       // dav
	_ "github.com/emersion/go-webdav/caldav"                // dav
	_ "github.com/emersion/go-webdav/carddav"               // dav
	_ "github.com/go-acme/lego/v4/certcrypto"               // acme
	_ "github.com/go-acme/lego/v4/certificate"              // acme
	_ "github.com/go-acme/lego/v4/challenge/dns01"          // acme
	_ "github.com/go-acme/lego/v4/challenge/http01"         // acme
	_ "github.com/go-acme/lego/v4/lego"                     // acme
	_ "github.com/go-acme/lego/v4/providers/dns/cloudflare" // acme: DNS-01 on Cloudflare
	_ "github.com/go-acme/lego/v4/registration"             // acme
	_ "github.com/go-webauthn/webauthn/webauthn"            // auth: passkeys
	_ "github.com/microcosm-cc/bluemonday"                  // webmail: HTML sanitizer
	_ "github.com/minio/minio-go/v7"                        // backup: S3 upload
	_ "github.com/pquerna/otp/totp"                         // auth: TOTP
	_ "golang.org/x/crypto/argon2"                          // auth
	_ "golang.org/x/crypto/bcrypt"                          // auth (imported hashes)
	_ "golang.org/x/net/html"                               // webmail: HTML rewriting (cid:, remote images)
	_ "golang.org/x/net/idna"                               // domains
	_ "golang.org/x/net/publicsuffix"                       // inbound: DMARC organizational domain; domains
	_ "golang.org/x/text/encoding/htmlindex"                // charsets
	_ "golang.org/x/time/rate"                              // in-memory rate limiting (smtp connections)
	_ "modernc.org/sqlite"                                  // store
)
