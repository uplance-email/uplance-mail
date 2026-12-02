package accounts

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Electronic signatures (store/esign.go, docs/TEAM.md "Signed commitments").
// They live here, not in internal/admin, because signing re-authenticates
// with the account password exactly like making an app password
// (checkPassword) and the request mail is one of this package's.
//
// The owner's (store.PermOwner):
//
//	GET  /api/admin/documents                   every document version (no bodies)
//	GET  /api/admin/documents/{id}              one version with its body
//	POST /api/admin/documents                   {title, body, required}: a new document
//	POST /api/admin/documents/{slug}/versions   {title, body, required}: its next version (retires the one before)
//	GET  /api/admin/signatures                  every request, signature and countersignature (?withdrawn=1 too)
//	POST /api/admin/signatures                  {documentId, userId}: ask an account to sign the current version
//	GET  /api/admin/signatures/{id}             the proof: request, document text, evidence
//	POST /api/admin/signatures/{id}/withdraw    a pending request
//	POST /api/admin/signatures/{id}/countersign {name, password | authKey}
//
// The signer's (any signed-in account):
//
//	GET  /api/account/documents                 own requests (pending, signed, countersigned)
//	GET  /api/account/documents/{id}            one, with the document text and evidence
//	POST /api/account/documents/{id}/sign       {sha256, read, lang, name, password | authKey}
//
// Nothing about where from is kept: no IP address, no user agent.

func (h *handler) esignRoutes() {
	api := h.api
	owner := func(pattern string, fn httpapi.HandlerFunc) { api.Staff(store.PermOwner, pattern, fn) }
	owner("GET /api/admin/documents", h.listSignDocuments)
	owner("GET /api/admin/documents/{id}", h.getSignDocument)
	owner("POST /api/admin/documents", h.createSignDocument)
	owner("POST /api/admin/documents/{slug}/versions", h.createSignDocument)
	owner("GET /api/admin/signatures", h.listSignRequests)
	owner("POST /api/admin/signatures", h.createSignRequest)
	owner("GET /api/admin/signatures/{id}", h.getSignProof)
	owner("POST /api/admin/signatures/{id}/withdraw", h.withdrawSignRequest)
	owner("POST /api/admin/signatures/{id}/countersign", h.countersign)
	api.User("GET /api/account/documents", h.myDocuments)
	api.User("GET /api/account/documents/{id}", h.myDocument)
	api.User("POST /api/account/documents/{id}/sign", h.signDocument)
}

type signDocDTO struct {
	ID        int64      `json:"id"`
	Slug      string     `json:"slug"`
	Version   int        `json:"version"`
	Title     string     `json:"title"`
	SHA256    string     `json:"sha256"`
	Required  bool       `json:"required"`
	Current   bool       `json:"current"`
	CreatedAt time.Time  `json:"createdAt"`
	RetiredAt *time.Time `json:"retiredAt"`
	Body      *string    `json:"body,omitempty"`
	// WithdrewRequests: pending requests for older versions that saving
	// this version withdrew (only in the answer to saving it).
	WithdrewRequests int `json:"withdrewRequests,omitempty"`
}

func toSignDocDTO(d *store.SignDocument, body bool) signDocDTO {
	out := signDocDTO{ID: d.ID, Slug: d.Slug, Version: d.Version, Title: d.Title, SHA256: d.SHA256, Required: d.Required,
		Current: d.Current(), CreatedAt: d.CreatedAt.UTC(), RetiredAt: timePtr(d.RetiredAt), WithdrewRequests: d.Withdrew}
	if body {
		out.Body = &d.Body
	}
	return out
}

type signReqDTO struct {
	ID          int64      `json:"id"`
	Status      string     `json:"status"`
	UserID      int64      `json:"userId,omitempty"` // 0 = the account was deleted
	Email       string     `json:"email"`
	Role        string     `json:"role,omitempty"` // owner's lists: the account's team role now
	RequestedAt time.Time  `json:"requestedAt"`
	WithdrawnAt *time.Time `json:"withdrawnAt"`
	// WithdrawnReason: "" (the owner withdrew it) or "new_version".
	WithdrawnReason string `json:"withdrawnReason,omitempty"`
	Document        struct {
		ID       int64  `json:"id"`
		Slug     string `json:"slug"`
		Version  int    `json:"version"`
		Title    string `json:"title"`
		SHA256   string `json:"sha256"`
		Required bool   `json:"required"`
		Current  bool   `json:"current"`
	} `json:"document"`
	SignedAt            *time.Time `json:"signedAt"`
	SignerName          string     `json:"signerName,omitempty"`
	SignerEmail         string     `json:"signerEmail,omitempty"`
	SignerMethod        string     `json:"signerMethod,omitempty"`
	EvidenceSHA256      string     `json:"evidenceSha256,omitempty"`
	CountersignedAt     *time.Time `json:"countersignedAt"`
	CountersignerName   string     `json:"countersignerName,omitempty"`
	CountersignerEmail  string     `json:"countersignerEmail,omitempty"`
	CountersignerMethod string     `json:"countersignerMethod,omitempty"`
	CountersignSHA256   string     `json:"countersignSha256,omitempty"`
}

func toSignReqDTO(r *store.SignRequest) signReqDTO {
	out := signReqDTO{ID: r.ID, Status: r.Status, UserID: r.UserID, Email: r.Email, RequestedAt: r.RequestedAt.UTC(),
		WithdrawnAt: timePtr(r.WithdrawnAt), WithdrawnReason: r.WithdrawnReason, SignedAt: timePtr(r.SignedAt), SignerName: r.SignerName, SignerEmail: r.SignerEmail,
		SignerMethod: r.SignerMethod, EvidenceSHA256: r.EvidenceSHA256, CountersignedAt: timePtr(r.CountersignedAt),
		CountersignerName: r.CountersignerName, CountersignerEmail: r.CountersignerEmail, CountersignerMethod: r.CountersignerMethod,
		CountersignSHA256: r.CountersignSHA256}
	out.Document.ID, out.Document.Slug, out.Document.Version, out.Document.Title = r.DocumentID, r.DocSlug, r.DocVersion, r.DocTitle
	out.Document.SHA256, out.Document.Required, out.Document.Current = r.DocSHA256, r.DocRequired, r.DocCurrent
	return out
}

// signProofDTO is everything the printable proof shows.
type signProofDTO struct {
	Request  signReqDTO `json:"request"`
	Body     string     `json:"body"`
	Evidence string     `json:"evidence"` // canonical JSON of the signature, hashed into evidenceSha256
	// Canonical JSON of the countersignature, hashed into countersignSha256.
	CountersignEvidence string `json:"countersignEvidence"`
	// Statements: the confirmation to tick, word for word, by language
	// (store.SignStatements); only to the signer of a pending request. The
	// evidence records the one ticked.
	Statements map[string]string `json:"statements,omitempty"`
}

func (h *handler) signProof(ctx context.Context, r *store.SignRequest) (*signProofDTO, error) {
	d, err := h.st.SignDocumentByID(ctx, r.DocumentID)
	if err != nil {
		return nil, err
	}
	return &signProofDTO{Request: toSignReqDTO(r), Body: d.Body, Evidence: r.Evidence, CountersignEvidence: r.CountersignEvidence}, nil
}

// signError maps the store's signature errors to answers.
func signError(err error) error {
	switch {
	case errors.Is(err, store.ErrSignState):
		return httpapi.Conflict("not_pending", "This request is no longer open for that.")
	case errors.Is(err, store.ErrSignChanged):
		return httpapi.Conflict("document_changed", "The document changed. Reload it and read the current version.")
	}
	return err
}

// signMethod is how u proves the password: the auth key on sign-in v2.
func signMethod(u *store.User) string {
	if u.AuthVersion >= 2 {
		return store.SignMethodKey
	}
	return store.SignMethodPassword
}

// ---------------------------------------------------------------- owner: documents

func (h *handler) listSignDocuments(w http.ResponseWriter, r *http.Request) error {
	docs, err := h.st.SignDocuments(r.Context())
	if err != nil {
		return err
	}
	out := make([]signDocDTO, 0, len(docs))
	for _, d := range docs {
		out = append(out, toSignDocDTO(d, false))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handler) getSignDocument(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	d, err := h.st.SignDocumentByID(r.Context(), id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, toSignDocDTO(d, true))
	return nil
}

func (h *handler) createSignDocument(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	slug := r.PathValue("slug")
	var in struct {
		Title    string `json:"title"`
		Body     string `json:"body"`
		Required bool   `json:"required"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields, codes := map[string]string{}, map[string]string{}
	if !store.ValidSignTitle(strings.TrimSpace(in.Title)) {
		fields["title"], codes["title"] = "Give it a title of up to 200 characters on one line.", "sign_title"
	}
	if strings.TrimSpace(in.Body) == "" || len(in.Body) > store.MaxSignBody || strings.ContainsRune(in.Body, 0) {
		fields["body"], codes["body"] = "The text is empty or larger than 200 KB.", "sign_body"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields).WithCodes(codes)
	}
	d, err := h.st.SaveSignDocument(ctx, slug, in.Title, in.Body, in.Required, u.ID)
	if err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "esign.document.create", Target: d.Slug,
		Detail: map[string]any{"version": d.Version, "title": d.Title, "sha256": d.SHA256, "required": d.Required, "withdrew": d.Withdrew}})
	httpapi.JSON(w, http.StatusCreated, toSignDocDTO(d, true))
	return nil
}

// ---------------------------------------------------------------- owner: requests

func (h *handler) listSignRequests(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	list, err := h.st.SignRequests(ctx, 0, r.URL.Query().Get("withdrawn") == "1")
	if err != nil {
		return err
	}
	roles := map[int64]string{}
	staff, err := h.st.StaffUsers(ctx)
	if err != nil {
		return err
	}
	for _, s := range staff {
		roles[s.ID] = s.StaffRole
	}
	out := make([]signReqDTO, 0, len(list))
	for _, q := range list {
		d := toSignReqDTO(q)
		d.Role = roles[q.UserID]
		out = append(out, d)
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handler) createSignRequest(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	u := httpapi.UserFrom(ctx)
	var in struct {
		DocumentID int64 `json:"documentId"`
		UserID     int64 `json:"userId"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.DocumentID <= 0 || in.UserID <= 0 {
		return httpapi.Invalid(map[string]string{"userId": "Choose a document and an account."})
	}
	q, err := h.st.CreateSignRequest(ctx, in.DocumentID, in.UserID, u.ID)
	switch {
	case errors.Is(err, store.ErrExists):
		return httpapi.Conflict("already_requested", "This account was already asked to sign this version.")
	case errors.Is(err, store.ErrSignDone):
		return httpapi.Conflict("already_signed", "This account already signed this version; it is not asked again.")
	case errors.Is(err, store.ErrSignChanged):
		return httpapi.Conflict("document_changed", "Only the current version of a document can be signed.")
	case errors.Is(err, store.ErrInvalid):
		return httpapi.Conflict("signer_not_active", "A suspended account cannot be asked to sign.")
	case err != nil:
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "esign.request", Target: q.Email,
		Detail: map[string]any{"request": q.ID, "document": q.DocSlug, "version": q.DocVersion}})
	if signer, err := h.st.UserByID(ctx, in.UserID); err == nil {
		h.notifySignRequest(ctx, signer, q)
	}
	httpapi.JSON(w, http.StatusCreated, toSignReqDTO(q))
	return nil
}

// notifySignRequest tells the account by mail that a document waits for
// its signature: the title, the version and the link, nothing else. A
// failure is logged; the request stays and shows in the app. The mail is
// in the signer's language: the owner's browser asked for it, so its
// Accept-Language says nothing about the signer (unset: German).
func (h *handler) notifySignRequest(ctx context.Context, u *store.User, q *store.SignRequest) {
	lang := h.mailLang(context.WithValue(ctx, browserLangKey{}, ""), u.ID)
	subject, body := render("signrequest", lang, map[string]string{"email": u.Email, "title": q.DocTitle,
		"version": strconv.Itoa(q.DocVersion), "link": strings.TrimSuffix(h.link("/settings/documents/"+strconv.FormatInt(q.ID, 10), nil), "?"),
		"brand": h.cfg.brand})
	if err := h.sendMail(ctx, u, u.Email, subject, body); err != nil {
		h.log.Warn("sign request notice failed", "user", u.ID, "err", err)
	}
}

func (h *handler) getSignProof(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	q, err := h.st.SignRequestByID(r.Context(), id)
	if err != nil {
		return err
	}
	p, err := h.signProof(r.Context(), q)
	if err != nil {
		return err
	}
	if q.UserID > 0 {
		if su, err := h.st.UserByID(r.Context(), q.UserID); err == nil {
			p.Request.Role = su.StaffRole
		}
	}
	httpapi.JSON(w, http.StatusOK, p)
	return nil
}

func (h *handler) withdrawSignRequest(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	q, err := h.st.WithdrawSignRequest(ctx, id)
	if err != nil {
		return signError(err)
	}
	h.audit(ctx, store.AuditEntry{UserID: httpapi.UserFrom(ctx).ID, Action: "esign.withdraw", Target: q.Email,
		Detail: map[string]any{"request": q.ID, "document": q.DocSlug, "version": q.DocVersion}})
	httpapi.JSON(w, http.StatusOK, toSignReqDTO(q))
	return nil
}

// signBody is a signature or countersignature as sent: the typed name and
// the password proof (checked like making an app password).
type signBody struct {
	SHA256   string `json:"sha256"`
	Read     bool   `json:"read"`
	Name     string `json:"name"`
	Lang     string `json:"lang"` // the language of the confirmation ticked (store.SignStatements)
	Password string `json:"password"`
	AuthKey  []byte `json:"authKey"` // sign-in v2
}

func (h *handler) countersign(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in signBody
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if !store.ValidSignName(in.Name) {
		return httpapi.Invalid(map[string]string{"name": "Type your full name (up to 200 characters, one line)."}).
			WithCodes(map[string]string{"name": "sign_name"})
	}
	q, err := h.st.SignRequestByID(ctx, id)
	if err != nil {
		return err
	}
	if q.Status != store.SignSigned {
		return signError(store.ErrSignState)
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	q, err = h.st.Countersign(ctx, id, u.ID, store.SignInput{Name: in.Name, Email: u.Email, Method: signMethod(u)})
	if err != nil {
		return signError(err)
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "esign.countersign", Target: q.SignerEmail,
		Detail: map[string]any{"request": q.ID, "document": q.DocSlug, "version": q.DocVersion, "evidence": q.CountersignSHA256}})
	httpapi.JSON(w, http.StatusOK, toSignReqDTO(q))
	return nil
}

// ---------------------------------------------------------------- signer

func (h *handler) myDocuments(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	list, err := h.st.SignRequests(r.Context(), u.ID, false)
	if err != nil {
		return err
	}
	out := make([]signReqDTO, 0, len(list))
	for _, q := range list {
		out = append(out, toSignReqDTO(q))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// myRequest is the user's own request id, else 404. A withdrawn one is
// shown (with why) but cannot be signed.
func (h *handler) myRequest(r *http.Request) (*store.SignRequest, error) {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return nil, err
	}
	q, err := h.st.SignRequestByID(r.Context(), id)
	if err != nil {
		return nil, err
	}
	if q.UserID != httpapi.UserFrom(r.Context()).ID {
		return nil, httpapi.ErrNotFound
	}
	return q, nil
}

func (h *handler) myDocument(w http.ResponseWriter, r *http.Request) error {
	q, err := h.myRequest(r)
	if err != nil {
		return err
	}
	p, err := h.signProof(r.Context(), q)
	if err != nil {
		return err
	}
	if q.Status == store.SignPending {
		p.Statements = store.SignStatements
	}
	httpapi.JSON(w, http.StatusOK, p)
	return nil
}

func (h *handler) signDocument(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in signBody
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	q, err := h.myRequest(r)
	if err != nil {
		return err
	}
	fields, codes := map[string]string{}, map[string]string{}
	if !in.Read {
		fields["read"], codes["read"] = "Confirm that you read and understood the document.", "sign_read"
	} else if _, ok := store.SignStatements[in.Lang]; !ok {
		fields["lang"] = "Say in which language the confirmation was shown (de or en)."
	}
	if !store.ValidSignName(in.Name) {
		fields["name"], codes["name"] = "Type your full name (up to 200 characters, one line).", "sign_name"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields).WithCodes(codes)
	}
	if q.Status != store.SignPending {
		return signError(store.ErrSignState)
	}
	if !q.DocCurrent || !strings.EqualFold(strings.TrimSpace(in.SHA256), q.DocSHA256) {
		return signError(store.ErrSignChanged)
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	q, err = h.st.Sign(ctx, q.ID, u.ID, in.SHA256, store.SignInput{Name: in.Name, Email: u.Email, Method: signMethod(u), Lang: in.Lang})
	if err != nil {
		return signError(err)
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "esign.sign", Target: u.Email,
		Detail: map[string]any{"request": q.ID, "document": q.DocSlug, "version": q.DocVersion, "evidence": q.EvidenceSHA256}})
	httpapi.JSON(w, http.StatusOK, toSignReqDTO(q))
	return nil
}
