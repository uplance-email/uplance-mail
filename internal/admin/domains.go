package admin

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// DomainDTO is a domain in the admin panel.
type DomainDTO struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	DisplayName string     `json:"displayName"`
	Kind        string     `json:"kind"`
	OwnerUserID int64      `json:"ownerUserId"`
	OwnerEmail  string     `json:"ownerEmail"`
	SignupOpen  bool       `json:"signupOpen"`
	Verified    bool       `json:"verified"`
	DKIM        bool       `json:"dkim"`
	Mailboxes   int64      `json:"mailboxes"`
	Aliases     int64      `json:"aliases"`
	DNSStatus   string     `json:"dnsStatus"`
	CreatedAt   time.Time  `json:"createdAt"`
	VerifiedAt  *time.Time `json:"verifiedAt"`
}

const domainSelect = `SELECT d.id, d.name, d.kind, COALESCE(d.owner_user_id, 0), COALESCE(u.email, ''), d.signup_open,
	d.verified_at, d.dkim_private_key <> '', d.created_at,
	(SELECT count(*) FROM addresses a WHERE a.domain_id = d.id AND a.kind = 'mailbox'),
	(SELECT count(*) FROM addresses a WHERE a.domain_id = d.id AND a.kind <> 'mailbox'),
	COALESCE((SELECT status FROM domains_checks c WHERE c.domain_id = d.id), '')
	FROM domains d LEFT JOIN users u ON u.id = d.owner_user_id`

func (h *handlers) queryDomains(ctx context.Context, where string, args []any, beforeID int64, limit int) ([]*DomainDTO, error) {
	q := domainSelect + ` WHERE ` + where
	if beforeID > 0 {
		q += ` AND d.id < ?`
		args = append(args, beforeID)
	}
	rows, err := h.st.Reader().QueryContext(ctx, q+` ORDER BY d.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DomainDTO
	for rows.Next() {
		var d DomainDTO
		var verified, created int64
		if err := rows.Scan(&d.ID, &d.Name, &d.Kind, &d.OwnerUserID, &d.OwnerEmail, &d.SignupOpen, &verified, &d.DKIM, &created,
			&d.Mailboxes, &d.Aliases, &d.DNSStatus); err != nil {
			return nil, err
		}
		d.Verified = verified > 0
		d.VerifiedAt = tptr(ms(verified))
		d.CreatedAt = ms(created)
		d.DisplayName = domains.UnicodeName(d.Name)
		out = append(out, &d)
	}
	return out, rows.Err()
}

func (h *handlers) domainDTO(ctx context.Context, id int64) (*DomainDTO, error) {
	list, err := h.queryDomains(ctx, "d.id = ?", []any{id}, 0, 1)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, store.ErrNotFound
	}
	return list[0], nil
}

func (h *handlers) listDomains(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 100, 500)
	if err != nil {
		return err
	}
	var before int64
	if cursor != "" {
		if before, err = strconv.ParseInt(cursor, 10, 64); err != nil {
			return httpapi.ErrInvalidCursor
		}
	}
	where := []string{"1 = 1"}
	var args []any
	q := r.URL.Query()
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		where = append(where, `(d.name LIKE ? ESCAPE '\' OR lower(COALESCE(u.email, '')) LIKE ? ESCAPE '\')`)
		args = append(args, likeEscape(s), likeEscape(s))
	}
	if k := q.Get("kind"); k == store.DomainPlatform || k == store.DomainUser {
		where = append(where, "d.kind = ?")
		args = append(args, k)
	}
	list, err := h.queryDomains(r.Context(), strings.Join(where, " AND "), args, before, limit+1)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *DomainDTO) DomainDTO { return *d },
		func(d *DomainDTO) string { return strconv.FormatInt(d.ID, 10) }))
	return nil
}

func (h *handlers) createDomain(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Name       string `json:"name"`
		SignupOpen bool   `json:"signupOpen"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name, err := store.NormalizeDomain(in.Name)
	if err != nil {
		return httpapi.Invalid(map[string]string{"name": "This is not a valid domain name."})
	}
	if in.SignupOpen {
		if err := h.pairedSignupGuard(ctx, name); err != nil {
			return err
		}
	}
	key, err := dkimkeys.Generate()
	if err != nil {
		return err
	}
	d, err := h.st.CreateDomain(ctx, store.CreateDomainParams{Name: name, Kind: store.DomainPlatform, SignupOpen: in.SignupOpen,
		Verified: true, DKIMSelector: domains.DKIMSelector(time.Now()), DKIMPrivateKey: key})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return httpapi.Invalid(map[string]string{"name": "This domain already exists."})
		}
		return err
	}
	h.audit(r, "admin.domain.create", d.Name, map[string]any{"signupOpen": in.SignupOpen})
	dto, err := h.domainDTO(ctx, d.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusCreated, dto)
	return nil
}

func (h *handlers) updateDomain(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	d, err := h.st.DomainByID(ctx, id)
	if err != nil {
		return err
	}
	var in struct {
		SignupOpen *bool `json:"signupOpen"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.SignupOpen != nil {
		if d.Kind != store.DomainPlatform {
			return httpapi.BadRequest("not_platform", "Only platform domains can be offered for signup.")
		}
		if *in.SignupOpen {
			if err := h.pairedSignupGuard(ctx, d.Name); err != nil {
				return err
			}
		}
		if err := h.st.SetDomainSignupOpen(ctx, id, *in.SignupOpen); err != nil {
			return err
		}
		h.audit(r, "admin.domain.signup", d.Name, map[string]any{"signupOpen": *in.SignupOpen})
	}
	dto, err := h.domainDTO(ctx, id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (h *handlers) deleteDomain(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	d, err := h.st.DomainByID(r.Context(), id)
	if err != nil {
		return err
	}
	// A user's own domain belongs to their account: deleting it needs a
	// rank above its owner's, like every other change of an account. One's
	// own domain is one's own to delete; an orphaned one has nobody left to
	// protect.
	if d.Kind == store.DomainUser && d.OwnerUserID != 0 {
		if me := httpapi.UserFrom(r.Context()); me == nil || me.ID != d.OwnerUserID {
			if err := h.a.API.ActOnIfExists(r.Context(), d.OwnerUserID); err != nil {
				return err
			}
		}
	}
	if err := h.st.DeleteDomain(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			return httpapi.Conflict("domain_has_mailboxes", "Delete or move the mailboxes on this domain first.")
		}
		return err
	}
	h.audit(r, "admin.domain.delete", d.Name, nil)
	httpapi.NoContent(w)
	return nil
}
