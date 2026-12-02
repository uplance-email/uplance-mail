package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/microcosm-cc/bluemonday"

	"uplancemail/internal/aliases"
	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/config"
	"uplancemail/internal/dav"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- send-as addresses

type addressDTO struct {
	Email string `json:"email"`
	Kind  string `json:"kind"` // mailbox | alias
	// Hidden marks a hide-my-email alias (internal/aliases, /settings/aliases).
	Hidden bool `json:"hidden"`
}

func (h *handler) listAddresses(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	list, err := h.st.ListAddresses(ctx, store.AddressFilter{UserID: u.ID})
	if err != nil {
		return err
	}
	hidden, err := aliases.AddressIDs(ctx, h.st, u.ID)
	if err != nil {
		return err
	}
	addrs := []addressDTO{}
	for _, a := range list {
		if a.Enabled && a.Kind != store.AddressCatchAll {
			addrs = append(addrs, addressDTO{Email: a.Email(), Kind: a.Kind, Hidden: hidden[a.ID]})
		}
	}
	domains := []string{}
	if own, err := h.st.ListDomains(ctx, u.ID); err == nil {
		for _, d := range own {
			if d.Verified() {
				domains = append(domains, d.Name)
			}
		}
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"addresses": addrs, "domains": domains})
	return nil
}

// ---------------------------------------------------------------- identities

type identityDTO struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	ReplyTo     string `json:"replyTo"`
	SignatureID int64  `json:"signatureId"` // 0 = none
	IsDefault   bool   `json:"isDefault"`
}

func toIdentityDTO(i *store.Identity) identityDTO {
	return identityDTO{ID: i.ID, Email: i.Email, DisplayName: i.DisplayName, ReplyTo: i.ReplyTo, SignatureID: i.SignatureID, IsDefault: i.IsDefault}
}

func (h *handler) listIdentities(w http.ResponseWriter, r *http.Request) error {
	list, err := h.st.ListIdentities(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	out := make([]identityDTO, 0, len(list))
	for _, i := range list {
		out = append(out, toIdentityDTO(i))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// optionalID reads {id} for PUT routes; 0 on the POST route.
func optionalID(r *http.Request) (int64, error) {
	if r.PathValue("id") == "" {
		return 0, nil
	}
	return httpapi.PathInt64(r, "id")
}

func (h *handler) saveIdentity(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var in identityDTO
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields := map[string]string{}
	email, ok := normEmail(in.Email)
	if !ok {
		fields["email"] = "This is not a valid email address."
	} else if can, err := h.st.CanSendAs(ctx, u.ID, email); err != nil {
		return err
	} else if !can {
		fields["email"] = "You can only send from your own addresses."
	}
	name := strings.TrimSpace(in.DisplayName)
	if !singleLine(name, 200) {
		fields["displayName"] = "Use at most 200 characters on one line."
	}
	replyTo := ""
	if strings.TrimSpace(in.ReplyTo) != "" {
		if replyTo, ok = normEmail(in.ReplyTo); !ok {
			fields["replyTo"] = "This is not a valid email address."
		}
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	ident := &store.Identity{ID: id, UserID: u.ID, Email: email, DisplayName: name, ReplyTo: replyTo, SignatureID: in.SignatureID, IsDefault: in.IsDefault}
	if err := h.st.SaveIdentity(ctx, ident); err != nil {
		if errors.Is(err, store.ErrExists) {
			// The web app shows error.identity_exists in the user's language.
			return &httpapi.Error{Status: http.StatusConflict, Code: "identity_exists",
				Message: "You already have an identity for this address. Edit that one instead."}
		}
		return err
	}
	status := http.StatusOK
	if id == 0 {
		status = http.StatusCreated
	}
	httpapi.JSON(w, status, toIdentityDTO(ident))
	return nil
}

func (h *handler) deleteIdentity(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	list, err := h.st.ListIdentities(ctx, u.ID)
	if err != nil {
		return err
	}
	for _, i := range list {
		if i.ID == id && i.IsDefault {
			return httpapi.BadRequest("default_identity", "Make another identity the default first.")
		}
	}
	if err := h.st.DeleteIdentity(ctx, u.ID, id); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- signatures

type signatureDTO struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	HTML string `json:"html"`
	Text string `json:"text"`
}

func (h *handler) listSignatures(w http.ResponseWriter, r *http.Request) error {
	list, err := h.st.ListSignatures(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	out := make([]signatureDTO, 0, len(list))
	for _, s := range list {
		out = append(out, signatureDTO{ID: s.ID, Name: s.Name, HTML: s.HTML, Text: s.Text})
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// cleanHTML sanitizes user HTML and derives the plain text if none was given.
func (h *handler) cleanHTML(html, text string) (string, string) {
	html = strings.TrimSpace(h.html.Sanitize(html))
	if strings.TrimSpace(text) == "" && html != "" {
		text = strings.TrimSpace(mailmsg.HTMLToText(html))
	}
	return html, text
}

// signaturePolicy is what a signature may hold: the compose editor's
// formatting (bold, italic, underline, links, lists, paragraphs, line breaks,
// quotes) and nothing that loads anything, so no images, not even by URL.
var signaturePolicy = sync.OnceValue(func() *bluemonday.Policy {
	p := bluemonday.NewPolicy()
	p.AllowElements("p", "div", "br", "span", "b", "strong", "i", "em", "u", "s", "strike", "ul", "ol", "li", "blockquote")
	p.AllowAttrs("href").OnElements("a")
	p.AllowURLSchemes("http", "https", "mailto")
	p.RequireParseableURLs(true)
	p.RequireNoFollowOnLinks(false)
	return p
})

// cleanSignature sanitizes a signature and derives the plain text if none was given.
func cleanSignature(html, text string) (string, string) {
	html = strings.TrimSpace(signaturePolicy().Sanitize(html))
	if strings.TrimSpace(text) == "" && html != "" {
		text = mailmsg.HTMLToText(html)
	}
	return html, strings.TrimSpace(text)
}

func (h *handler) saveSignature(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var in signatureDTO
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || !singleLine(name, 100) {
		return httpapi.Invalid(map[string]string{"name": "Give it a name of up to 100 characters."})
	}
	if len(in.HTML) > 64<<10 || len(in.Text) > 64<<10 {
		return httpapi.Invalid(map[string]string{"text": "The signature is too long."})
	}
	if id == 0 {
		if list, err := h.st.ListSignatures(ctx, u.ID); err != nil {
			return err
		} else if len(list) >= 50 {
			return httpapi.BadRequest("too_many", "You can keep up to 50 signatures.")
		}
	}
	html, text := cleanSignature(in.HTML, in.Text)
	sig := &store.Signature{ID: id, UserID: u.ID, Name: name, HTML: html, Text: text}
	if err := h.st.SaveSignature(ctx, sig); err != nil {
		return err
	}
	status := http.StatusOK
	if id == 0 {
		status = http.StatusCreated
	}
	httpapi.JSON(w, status, signatureDTO{ID: sig.ID, Name: sig.Name, HTML: sig.HTML, Text: sig.Text})
	return nil
}

func (h *handler) deleteSignature(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := h.st.DeleteSignature(r.Context(), httpapi.UserFrom(r.Context()).ID, id); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- vacation

type vacationDTO struct {
	Enabled      bool       `json:"enabled"`
	Subject      string     `json:"subject"`
	BodyText     string     `json:"bodyText"`
	BodyHTML     string     `json:"bodyHtml"`
	StartsAt     *time.Time `json:"startsAt"`
	EndsAt       *time.Time `json:"endsAt"`
	IntervalDays int        `json:"intervalDays"`
}

func toVacationDTO(v *store.Vacation) vacationDTO {
	return vacationDTO{Enabled: v.Enabled, Subject: v.Subject, BodyText: v.BodyText, BodyHTML: v.BodyHTML,
		StartsAt: timePtr(v.StartsAt), EndsAt: timePtr(v.EndsAt), IntervalDays: v.IntervalDays}
}

func (h *handler) getVacation(w http.ResponseWriter, r *http.Request) error {
	v, err := h.st.GetVacation(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, toVacationDTO(v))
	return nil
}

func (h *handler) putVacation(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in vacationDTO
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields := map[string]string{}
	subject := strings.TrimSpace(in.Subject)
	if !singleLine(subject, 500) {
		fields["subject"] = "Use at most 500 characters on one line."
	}
	if len(in.BodyText) > 64<<10 || len(in.BodyHTML) > 256<<10 {
		fields["bodyText"] = "The message is too long."
	}
	if in.Enabled && strings.TrimSpace(in.BodyText) == "" && strings.TrimSpace(in.BodyHTML) == "" {
		fields["bodyText"] = "Write the reply people should get."
	}
	if in.IntervalDays == 0 {
		in.IntervalDays = 7
	}
	if in.IntervalDays < 1 || in.IntervalDays > 365 {
		fields["intervalDays"] = "Use 1 to 365 days."
	}
	v := &store.Vacation{UserID: u.ID, Enabled: in.Enabled, Subject: subject, IntervalDays: in.IntervalDays}
	if in.StartsAt != nil {
		v.StartsAt = *in.StartsAt
	}
	if in.EndsAt != nil {
		v.EndsAt = *in.EndsAt
	}
	if !v.StartsAt.IsZero() && !v.EndsAt.IsZero() && !v.EndsAt.After(v.StartsAt) {
		fields["endsAt"] = "The end must be after the start."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	v.BodyHTML, v.BodyText = h.cleanHTML(in.BodyHTML, in.BodyText)
	if err := h.st.SetVacation(ctx, v); err != nil {
		return err
	}
	return h.getVacation(w, r)
}

// ---------------------------------------------------------------- forwarding

type forwardTargetDTO struct {
	Address  string `json:"address"`
	Verified bool   `json:"verified"`
}

type forwardingDTO struct {
	Enabled  bool               `json:"enabled"`
	KeepCopy bool               `json:"keepCopy"`
	Targets  []forwardTargetDTO `json:"targets"`
}

func (h *handler) forwarding(ctx context.Context, userID int64) (forwardingDTO, *store.Forwarding, error) {
	f, err := h.st.GetForwarding(ctx, userID)
	if err != nil {
		return forwardingDTO{}, nil, err
	}
	dto := forwardingDTO{Enabled: f.Enabled, KeepCopy: f.KeepCopy, Targets: []forwardTargetDTO{}}
	for _, t := range f.Targets {
		dto.Targets = append(dto.Targets, forwardTargetDTO{Address: t.Address, Verified: !t.VerifiedAt.IsZero()})
	}
	return dto, f, nil
}

func (h *handler) getForwarding(w http.ResponseWriter, r *http.Request) error {
	dto, _, err := h.forwarding(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (h *handler) putForwarding(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	u := httpapi.UserFrom(ctx)
	var in struct {
		Enabled  bool     `json:"enabled"`
		KeepCopy bool     `json:"keepCopy"`
		Targets  []string `json:"targets"`
		// Only when adding a target: the password (or the v2 auth key) and,
		// while 2FA is on, a code or a passkey assertion for
		// POST /api/account/2fa/reauth/passkey. Removing needs none.
		Password     string          `json:"password"`
		AuthKey      []byte          `json:"authKey"`
		Code         string          `json:"code"`
		PasskeyToken string          `json:"passkeyToken"`
		Credential   json.RawMessage `json:"credential"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if len(in.Targets) > 10 {
		return httpapi.Invalid(map[string]string{"targets": "Forward to at most 10 addresses."})
	}
	targets := []string{}
	seen := map[string]bool{}
	for _, t := range in.Targets {
		addr, ok := normEmail(t)
		if !ok {
			return httpapi.Invalid(map[string]string{"targets": strings.TrimSpace(t) + " is not a valid email address."})
		}
		if can, err := h.st.CanSendAs(ctx, u.ID, addr); err != nil {
			return err
		} else if can {
			return httpapi.Invalid(map[string]string{"targets": addr + " is one of your own addresses."})
		}
		if !seen[addr] {
			seen[addr] = true
			targets = append(targets, addr)
		}
	}
	_, before, err := h.forwarding(ctx, u.ID)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, t := range before.Targets {
		known[t.Address] = true
	}
	var fresh []string
	for _, t := range targets {
		if !known[t] {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) > 0 {
		// A new target receives all mail (and, once confirmed, may be used by
		// filters): a stolen session alone must not be enough to add one.
		if err := h.a.Auth.Confirm(ctx, u, httpapi.SessionFrom(ctx), auth.Reauth{Password: in.Password, AuthKey: in.AuthKey,
			Code: in.Code, PasskeyToken: in.PasskeyToken, Credential: in.Credential}, h.client(r)); err != nil {
			return reauthError(err, in.PasskeyToken != "")
		}
		if ok, err := h.a.Auth.Allow(ctx, "accounts:mail:"+itoa(u.ID), auth.Limit{Max: limitMail.Max - len(fresh) + 1, Window: limitMail.Window}); err != nil {
			return err
		} else if !ok {
			return &auth.RateLimitedError{RetryAfter: limitMail.Window}
		}
	}
	if err := h.st.SetForwarding(ctx, u.ID, in.Enabled, in.KeepCopy, targets); err != nil {
		return err
	}
	for _, t := range fresh {
		_ = h.a.Auth.Hit(ctx, "accounts:mail:"+itoa(u.ID))
		if err := h.sendForwardConfirm(ctx, u, t); err != nil {
			h.log.Warn("forward confirmation mail failed", "user", u.ID, "err", err)
		}
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "settings.forwarding",
		Detail: map[string]any{"enabled": in.Enabled, "keepCopy": in.KeepCopy, "targets": targets}})
	return h.getForwarding(w, r)
}

func (h *handler) sendForwardConfirm(ctx context.Context, u *store.User, target string) error {
	token, err := h.newToken(ctx, "forward", u.ID, target, forwardTTL)
	if err != nil {
		return err
	}
	link := h.link("/verify", url.Values{"type": {"forward"}, "token": {token}})
	subject, body := render("forward", h.mailLang(ctx, u.ID), map[string]string{"email": u.Email, "target": target, "link": link, "brand": h.cfg.brand})
	return h.sendMail(ctx, u, target, subject, body)
}

func (h *handler) resendForward(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	u := httpapi.UserFrom(ctx)
	var in struct {
		Address string `json:"address"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	addr, _ := normEmail(in.Address)
	_, f, err := h.forwarding(ctx, u.ID)
	if err != nil {
		return err
	}
	found := false
	for _, t := range f.Targets {
		if t.Address == addr {
			if !t.VerifiedAt.IsZero() {
				return httpapi.BadRequest("already_verified", "This address has already accepted.")
			}
			found = true
		}
	}
	if !found {
		return httpapi.ErrNotFound
	}
	if err := h.limit(ctx, "accounts:mail:"+itoa(u.ID), limitMail, true); err != nil {
		return err
	}
	if err := h.sendForwardConfirm(ctx, u, addr); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (h *handler) confirmForward(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Token string `json:"token"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(ctx, "accounts:token:"+auth.ClientKey(h.api.ClientIP(r)), limitResetClient, true); err != nil {
		return err
	}
	uid, target, err := h.useToken(ctx, "forward", in.Token)
	if err != nil {
		return err
	}
	if err := h.st.SetForwardTargetVerified(ctx, uid, target, true); errors.Is(err, store.ErrNotFound) {
		return errBadToken
	} else if err != nil {
		return err
	}
	var owner string
	if u, err := h.st.UserByID(ctx, uid); err == nil {
		owner = u.Email
	}
	h.audit(ctx, store.AuditEntry{UserID: uid, Action: "settings.forwarding.confirm", Target: target})
	httpapi.JSON(w, http.StatusOK, map[string]string{"address": target, "from": owner})
	return nil
}

// ---------------------------------------------------------------- filters

type filterDTO struct {
	ID         int64                   `json:"id"`
	Position   int                     `json:"position"`
	Name       string                  `json:"name"`
	Enabled    bool                    `json:"enabled"`
	MatchAll   bool                    `json:"matchAll"`
	Conditions []store.FilterCondition `json:"conditions"`
	Actions    []store.FilterAction    `json:"actions"`
	Stop       bool                    `json:"stop"`
}

func toFilterDTO(f *store.Filter) filterDTO {
	d := filterDTO{ID: f.ID, Position: f.Position, Name: f.Name, Enabled: f.Enabled, MatchAll: f.MatchAll,
		Conditions: f.Conditions, Actions: f.Actions, Stop: f.Stop}
	if d.Conditions == nil {
		d.Conditions = []store.FilterCondition{}
	}
	if d.Actions == nil {
		d.Actions = []store.FilterAction{}
	}
	return d
}

func (h *handler) listFilters(w http.ResponseWriter, r *http.Request) error {
	list, err := h.st.ListFilters(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	out := make([]filterDTO, 0, len(list))
	for _, f := range list {
		out = append(out, toFilterDTO(f))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handler) saveFilter(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var in filterDTO
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if !singleLine(name, 200) {
		return httpapi.Invalid(map[string]string{"name": "Use at most 200 characters on one line."})
	}
	if len(in.Conditions) == 0 {
		return httpapi.Invalid(map[string]string{"conditions": "Add at least one condition."})
	}
	if len(in.Actions) == 0 {
		return httpapi.Invalid(map[string]string{"actions": "Add at least one action."})
	}
	// A filter must not turn the account into an open relay: forwarding
	// actions may only go to targets confirmed under Forwarding.
	var verified map[string]bool
	for i, a := range in.Actions {
		if a.Type != store.FilterActionForward {
			continue
		}
		if verified == nil {
			_, f, err := h.forwarding(ctx, u.ID)
			if err != nil {
				return err
			}
			verified = map[string]bool{}
			for _, t := range f.Targets {
				if !t.VerifiedAt.IsZero() {
					verified[t.Address] = true
				}
			}
		}
		addr, ok := normEmail(a.Value)
		if !ok || !verified[addr] {
			return httpapi.Invalid(map[string]string{"actions": "Forward only to addresses confirmed under Forwarding."})
		}
		in.Actions[i].Value = addr
	}
	f := &store.Filter{ID: id, UserID: u.ID, Name: name, Enabled: in.Enabled, MatchAll: in.MatchAll,
		Conditions: in.Conditions, Actions: in.Actions, Stop: in.Stop}
	if err := h.st.SaveFilter(ctx, f); err != nil {
		return err
	}
	status := http.StatusOK
	if id == 0 {
		status = http.StatusCreated
	}
	httpapi.JSON(w, status, toFilterDTO(f))
	return nil
}

func (h *handler) deleteFilter(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := h.st.DeleteFilter(r.Context(), httpapi.UserFrom(r.Context()).ID, id); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (h *handler) reorderFilters(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if len(in.IDs) > 500 {
		return httpapi.BadRequest("too_many", "Too many ids")
	}
	if err := h.st.ReorderFilters(r.Context(), httpapi.UserFrom(r.Context()).ID, in.IDs); err != nil {
		return err
	}
	return h.listFilters(w, r)
}

// ---------------------------------------------------------------- preferences

// Preferences live in user_settings under "web.*". Unknown keys are refused.
type preferencesDTO struct {
	Theme            string `json:"theme"`            // system | light | dark
	Density          string `json:"density"`          // comfortable | compact
	ShowImages       bool   `json:"showImages"`       // load remote images without asking
	ConversationView bool   `json:"conversationView"` // group messages into threads
	PageSize         int    `json:"pageSize"`         // 25 | 50 | 100
	UndoSendSeconds  int    `json:"undoSendSeconds"`  // 0 | 5 | 10 | 20 | 30 (internal/webmail reads it too)
	Effects          string `json:"effects"`          // seasonal look: one of effectsChoices; "" = never chosen (the device's own choice stays)
	Language         string `json:"language"`         // de | en | "" = automatic (the device's choice, else the browser's); system mail in German then
}

var defaultPreferences = preferencesDTO{Theme: "system", Density: "comfortable", ShowImages: false, ConversationView: true,
	PageSize: 50, UndoSendSeconds: 10}

// effectsChoices are the values of web.effects (web/src/components/effects).
var effectsChoices = map[string]bool{"automatic": true, "christmas": true, "newyear": true, "winter": true, "spring": true,
	"summer": true, "autumn": true, "halloween": true, "stars": true, "off": true}

const (
	prefTheme    = "web.theme"
	prefDensity  = "web.density"
	prefImages   = "web.showImages"
	prefThreads  = "web.conversationView"
	prefPageSize = "web.pageSize"
	prefUndo     = "web.undoSendSeconds"
	prefEffects  = "web.effects"
	prefLanguage = "web.language"
)

// validLanguage: the web app's languages, "" = automatic.
func validLanguage(v string) bool { return v == "" || v == langDE || v == langEN }

func (h *handler) preferences(ctx context.Context, userID int64) (preferencesDTO, error) {
	p := defaultPreferences
	m, err := h.st.UserSettings(ctx, userID)
	if err != nil {
		return p, err
	}
	if v := m[prefTheme]; v == "light" || v == "dark" || v == "system" {
		p.Theme = v
	}
	if v := m[prefDensity]; v == "compact" || v == "comfortable" {
		p.Density = v
	}
	if v, ok := m[prefImages]; ok {
		p.ShowImages = v == "1"
	}
	if v, ok := m[prefThreads]; ok {
		p.ConversationView = v == "1"
	}
	if n, err := strconv.Atoi(m[prefPageSize]); err == nil && validPageSize(n) {
		p.PageSize = n
	}
	if n, err := strconv.Atoi(m[prefUndo]); err == nil && validUndo(n) {
		p.UndoSendSeconds = n
	}
	if v := m[prefEffects]; effectsChoices[v] {
		p.Effects = v
	}
	if v := m[prefLanguage]; validLanguage(v) {
		p.Language = v
	}
	return p, nil
}

func validPageSize(n int) bool { return n == 25 || n == 50 || n == 100 }
func validUndo(n int) bool     { return n == 0 || n == 5 || n == 10 || n == 20 || n == 30 }

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func (h *handler) getPreferences(w http.ResponseWriter, r *http.Request) error {
	p, err := h.preferences(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, p)
	return nil
}

func (h *handler) putPreferences(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Theme            *string `json:"theme"`
		Density          *string `json:"density"`
		ShowImages       *bool   `json:"showImages"`
		ConversationView *bool   `json:"conversationView"`
		PageSize         *int    `json:"pageSize"`
		UndoSendSeconds  *int    `json:"undoSendSeconds"`
		Effects          *string `json:"effects"`
		Language         *string `json:"language"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	set := map[string]string{}
	fields := map[string]string{}
	if in.Theme != nil {
		if v := *in.Theme; v == "light" || v == "dark" || v == "system" {
			set[prefTheme] = v
		} else {
			fields["theme"] = "Pick light, dark or system."
		}
	}
	if in.Density != nil {
		if v := *in.Density; v == "compact" || v == "comfortable" {
			set[prefDensity] = v
		} else {
			fields["density"] = "Pick comfortable or compact."
		}
	}
	if in.ShowImages != nil {
		set[prefImages] = b01(*in.ShowImages)
	}
	if in.ConversationView != nil {
		set[prefThreads] = b01(*in.ConversationView)
	}
	if in.PageSize != nil {
		if validPageSize(*in.PageSize) {
			set[prefPageSize] = strconv.Itoa(*in.PageSize)
		} else {
			fields["pageSize"] = "Pick 25, 50 or 100."
		}
	}
	if in.UndoSendSeconds != nil {
		if validUndo(*in.UndoSendSeconds) {
			set[prefUndo] = strconv.Itoa(*in.UndoSendSeconds)
		} else {
			fields["undoSendSeconds"] = "Pick 0, 5, 10, 20 or 30 seconds."
		}
	}
	if in.Effects != nil {
		if effectsChoices[*in.Effects] {
			set[prefEffects] = *in.Effects
		} else {
			fields["effects"] = "Pick automatic, off or one of the seasons."
		}
	}
	if in.Language != nil {
		if validLanguage(*in.Language) {
			set[prefLanguage] = *in.Language
		} else {
			fields["language"] = "Pick de, en or \"\" (automatic)."
		}
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	for k, v := range set {
		if err := h.st.SetUserSetting(ctx, u.ID, k, v); err != nil {
			return err
		}
	}
	return h.getPreferences(w, r)
}

// ---------------------------------------------------------------- connect your apps

type endpointDTO struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // "SSL/TLS" | "STARTTLS"
}

func port(addr string) int {
	if !config.Enabled(addr) {
		return 0
	}
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

func (h *handler) connectInfo(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	c := h.a.Cfg
	// The configured port, or the bound one when configured as ":0".
	portOf := func(name, addr string) int {
		if !config.Enabled(addr) {
			return 0
		}
		if p := port(addr); p > 0 {
			return p
		}
		return port(h.a.Addr(name))
	}
	list := func(tlsName, tlsAddr, startName, startAddr string) []endpointDTO {
		out := []endpointDTO{}
		if p := portOf(tlsName, tlsAddr); p > 0 {
			out = append(out, endpointDTO{Host: h.cfg.clientHost, Port: p, Security: "SSL/TLS"})
		}
		if p := portOf(startName, startAddr); p > 0 {
			out = append(out, endpointDTO{Host: h.cfg.clientHost, Port: p, Security: "STARTTLS"})
		}
		return out
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{
		"username": u.Email,
		"imap":     list(app.ListenIMAPS, c.IMAPSAddr, app.ListenIMAP, c.IMAPAddr),
		"smtp":     list(app.ListenSubmissions, c.SubmissionsAddr, app.ListenSubmission, c.SubmissionAddr),
		"dav":      davInfo(r, h.a, c.PublicURL, u),
	})
	return nil
}

// davInfo is the CardDAV/CalDAV block of "Connect your apps" (null when the
// dav module is not linked).
func davInfo(r *http.Request, a *app.App, publicURL string, u *store.User) *dav.DAVInfo {
	base := strings.TrimRight(publicURL, "/")
	if base == "" {
		base = "https://" + r.Host
	}
	return dav.Info(r.Context(), a, base, u)
}
