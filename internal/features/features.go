// Package features links every feature package into a binary: importing it
// (for side effects) runs their init functions, which register each module
// with internal/app. cmd/uplancemail and the end-to-end tests import it.
//
// All planned packages are already listed, so feature agents do not need to
// edit this file.
package features

import (
	_ "uplancemail/internal/accounts"
	_ "uplancemail/internal/acme"
	_ "uplancemail/internal/admin"
	_ "uplancemail/internal/aliases"
	_ "uplancemail/internal/backup"
	_ "uplancemail/internal/billing"
	_ "uplancemail/internal/booking"
	_ "uplancemail/internal/books"
	_ "uplancemail/internal/dav"
	_ "uplancemail/internal/diagnostics"
	_ "uplancemail/internal/discord"
	_ "uplancemail/internal/dmarcreports"
	_ "uplancemail/internal/domains"
	_ "uplancemail/internal/homecontent"
	_ "uplancemail/internal/imap"
	_ "uplancemail/internal/imgproxy"
	_ "uplancemail/internal/inbound"
	_ "uplancemail/internal/jobs"
	_ "uplancemail/internal/keylookup"
	_ "uplancemail/internal/legal"
	_ "uplancemail/internal/logs"
	_ "uplancemail/internal/news"
	_ "uplancemail/internal/notices"
	_ "uplancemail/internal/notify"
	_ "uplancemail/internal/outbound"
	_ "uplancemail/internal/publicstats"
	_ "uplancemail/internal/referral"
	_ "uplancemail/internal/rules"
	_ "uplancemail/internal/sealer"
	_ "uplancemail/internal/securemsg"
	_ "uplancemail/internal/support"
	_ "uplancemail/internal/webmail"
	_ "uplancemail/internal/wkd"
)
