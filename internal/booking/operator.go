package booking

import (
	"context"
	"log/slog"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Operator is the owner side of booking pages for the admin CLI
// (cmd/uplancemail "booking page"), without a running server: pages are
// created through the same checks and writes as POST /api/booking/pages
// (addPage). scan is the outbound spam check of page texts
// (outbound.NewTextScanner); nil refuses nothing.
type Operator struct{ s *service }

func NewOperator(cfg *config.Config, st *store.Store, scan submit.TextScanner, log *slog.Logger) *Operator {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if scan == nil {
		scan = &submit.Switch{}
	}
	a := &app.App{Cfg: cfg, Store: st, Log: log}
	return &Operator{s: &service{a: a, st: st, log: log.With("pkg", "booking"), scan: scan, now: time.Now}}
}

// CreatePage creates a page of u; the errors are those of the route
// (*httpapi.Error with the field codes, slug_taken, page_limit, no_key,
// page_changes, content_refused).
func (o *Operator) CreatePage(ctx context.Context, u *store.User, in PageInput) (PageDTO, error) {
	id, err := o.s.addPage(ctx, u, &in)
	if err != nil {
		return PageDTO{}, err
	}
	return o.s.onePage(ctx, u, id)
}

// Pages lists u's pages (oldest first) and the plan's number of pages
// (-1 = unlimited).
func (o *Operator) Pages(ctx context.Context, u *store.User) ([]PageDTO, int64, error) {
	return o.s.userPages(ctx, u)
}
