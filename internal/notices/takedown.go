package notices

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"uplancemail/internal/aliases"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/legal/terms"
	"uplancemail/internal/store"
)

// Takedown notices: after the team acted on a report (a notice of illegal
// content from /report, a takedown request or abuse complaint by mail), a
// moderator tells the account that owns what was acted on, with the
// statement of reasons (DSA Art. 17) and what to fix:
//
//	POST /api/admin/notices/takedown  moderate: {target, measure, note?, category?, duration?, automated?, ticketId?}
//	  → {id, number, kind}
//
// target is an address (a mailbox, an alias, a forward-only address: its
// owner, or the owner of its domain), an account's sign-in address, or a
// domain (its owner; platform domains have none). A hide-my-email alias is
// told through the alias (MailTo), and the answer never names its account.
// The moderator must outrank the account (httpapi.ActOn). The notifier is
// never named in the notice.

// Limits of a takedown notice.
const (
	maxTakedownTarget = 300
	maxMeasure        = 1000
)

type takedownReq struct {
	Target    string `json:"target"`
	Measure   string `json:"measure"`
	Note      string `json:"note"`
	Category  string `json:"category"`
	Duration  string `json:"duration"`
	Automated bool   `json:"automated"`
	TicketID  int64  `json:"ticketId"`
}

// Target kinds in the answer.
const (
	targetAccount = "account"
	targetAddress = "address"
	targetAlias   = "alias"
	targetDomain  = "domain"
)

func (s *service) takedown(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	var req takedownReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	req.Target = strings.ToLower(strings.TrimSpace(req.Target))
	req.Measure = strings.TrimSpace(req.Measure)
	req.Note = strings.TrimSpace(req.Note)
	fields := map[string]string{}
	switch {
	case req.Target == "":
		fields["target"] = "required"
	case utf8.RuneCountInString(req.Target) > maxTakedownTarget:
		fields["target"] = "too_long"
	}
	switch {
	case req.Measure == "":
		fields["measure"] = "required"
	case utf8.RuneCountInString(req.Measure) > maxMeasure:
		fields["measure"] = "too_long"
	}
	if utf8.RuneCountInString(req.Note) > maxNote {
		fields["note"] = "too_long"
	}
	if req.Category != "" && !slices.Contains(ReportCategories, req.Category) {
		fields["category"] = "invalid"
	}
	switch req.Duration {
	case "":
		req.Duration = DurationUntilLifted
	case DurationUntilLifted, DurationPermanent:
	default:
		fields["duration"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	t, err := resolveTarget(ctx, s.st, req.Target)
	if err != nil {
		return err
	}
	if _, err := s.a.API.ActOn(ctx, t.userID); err != nil {
		return err
	}
	section := terms.SectionAbuse
	if req.Category != "" && req.Category != "abuse" {
		section = terms.SectionIllegal
	}
	var id int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		id, err = Add(ctx, tx, Notice{UserID: t.userID, Kind: KindTakedown, Ref: "takedown:" + req.Target, MailTo: t.mailTo,
			Facts: Facts{Target: req.Target, Measure: req.Measure, Note: req.Note, Category: req.Category, Duration: req.Duration,
				Section: section, AutomatedDetection: req.Automated}})
		if err != nil {
			return err
		}
		detail := map[string]any{"notice": refOf(id), "target": req.Target, "kind": t.kind, "category": req.Category, "duration": req.Duration}
		if req.TicketID > 0 {
			detail["ticket"] = req.TicketID
		}
		// The account is named in the audit only when the moderator may
		// see it anyway (not behind a hide-my-email alias).
		target := req.Target
		if t.kind != targetAlias {
			target = strconv.FormatInt(t.userID, 10)
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "notices.takedown", Target: target, Detail: detail})
	})
	if err != nil {
		return err
	}
	s.Wake()
	httpapi.JSON(w, http.StatusCreated, map[string]any{"id": id, "number": refOf(id), "kind": t.kind})
	return nil
}

type takedownTarget struct {
	userID int64
	mailTo string // the alias, for a hide-my-email alias
	kind   string // target*
}

// resolveTarget finds the account a takedown target belongs to.
func resolveTarget(ctx context.Context, st *store.Store, target string) (*takedownTarget, error) {
	notFound := httpapi.Invalid(map[string]string{"target": "not_found"})
	if !strings.Contains(target, "@") {
		d, err := st.DomainByName(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound
		}
		if err != nil {
			return nil, err
		}
		if d.Kind != store.DomainUser || d.OwnerUserID == 0 {
			return nil, httpapi.Invalid(map[string]string{"target": "platform_domain"})
		}
		return &takedownTarget{userID: d.OwnerUserID, kind: targetDomain}, nil
	}
	local, domain, err := store.SplitAddress(target)
	if err != nil {
		return nil, httpapi.Invalid(map[string]string{"target": "invalid"})
	}
	var addrUser, owner int64
	err = st.Reader().QueryRowContext(ctx, `SELECT COALESCE(a.user_id, 0), COALESCE(d.owner_user_id, 0)
		FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE lower(a.local_part) = ? AND lower(d.name) = ?`, store.BaseLocalPart(local), domain).Scan(&addrUser, &owner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A sign-in address that is no address row (an outside address).
		u, err := st.UserByEmail(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound
		}
		if err != nil {
			return nil, err
		}
		return &takedownTarget{userID: u.ID, kind: targetAccount}, nil
	case err != nil:
		return nil, err
	}
	if addrUser == 0 {
		// Forward-only: the domain's owner set it up.
		if owner == 0 {
			return nil, notFound
		}
		return &takedownTarget{userID: owner, kind: targetAddress}, nil
	}
	own, _, err := aliases.SenderState(ctx, st.Reader(), addrUser, target)
	if err != nil {
		return nil, err
	}
	if own {
		return &takedownTarget{userID: addrUser, mailTo: target, kind: targetAlias}, nil
	}
	return &takedownTarget{userID: addrUser, kind: targetAddress}, nil
}
