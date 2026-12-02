package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Electronic signatures inside the app (core migration 0016, docs/TEAM.md
// "Signed commitments"): the owner keeps documents (versions are immutable,
// each with the SHA-256 of its exact body), asks accounts to sign the
// current version, and countersigns what was signed. A document flagged
// required must be countersigned in its current version before an account
// gets a team role (internal/admin, MissingSignatures).
//
// Only when and how is kept, never where from: no IP address, no user
// agent. A signature survives the deletion of the signer's account (the
// name and address at signing stay) and is never deleted.

// Limits of a document.
const (
	MaxSignTitle = 200
	MaxSignBody  = 200 << 10
	MaxSignName  = 200
)

// Sign request states.
const (
	SignPending       = "pending"
	SignWithdrawn     = "withdrawn"
	SignSigned        = "signed"
	SignCountersigned = "countersigned"
)

// Why a request was withdrawn (SignRequest.WithdrawnReason).
const (
	SignWithdrawnByOwner    = ""            // the owner withdrew it
	SignWithdrawnNewVersion = "new_version" // a newer version of the document was saved
)

// SignStatements is the confirmation the signer ticks, word for word, by
// language: the web app shows it from here (the proof's statements) and the
// evidence records the one ticked, with its language.
var SignStatements = map[string]string{
	"de": "Ich habe das Dokument gelesen und verstanden.",
	"en": "I have read and understood the document.",
}

// Signing methods: how the signer proved it was them.
const (
	SignMethodPassword = "password" // the account password (sign-in v1)
	SignMethodKey      = "key"      // the auth key derived from the password (sign-in v2)
)

var (
	// ErrSignState: the request is not in the state the action needs
	// (signing a request that is not pending, countersigning one that is
	// not signed, withdrawing one that is not pending).
	ErrSignState = errors.New("store: the request is not in a state for this")
	// ErrSignChanged: the document was changed (a newer version) or the
	// hash the signer saw is not the stored one.
	ErrSignChanged = errors.New("store: the document changed")
	// ErrSignDone: the account already signed this version (signed or
	// countersigned); it is not asked again.
	ErrSignDone = errors.New("store: this version was already signed")
)

// SignDocument is one version of a document.
type SignDocument struct {
	ID        int64
	Slug      string
	Version   int
	Title     string
	Body      string // empty in lists (SignDocuments)
	SHA256    string // hex SHA-256 of Body's exact bytes
	Required  bool   // required before a team role
	CreatedAt time.Time
	CreatedBy int64 // 0 = unknown or deleted
	RetiredAt time.Time
	// Withdrew: how many pending requests for older versions saving this
	// version withdrew (SaveSignDocument only).
	Withdrew int
}

// Current reports whether this is the document's current version.
func (d *SignDocument) Current() bool { return d.RetiredAt.IsZero() }

// SignRequest is a request to sign a document version, and its signature
// and countersignature once there are.
type SignRequest struct {
	ID          int64
	DocumentID  int64
	UserID      int64  // 0 once the account was deleted
	Email       string // the account's address when asked
	RequestedBy int64
	RequestedAt time.Time
	Status      string
	WithdrawnAt time.Time
	// WithdrawnReason: SignWithdrawnByOwner or SignWithdrawnNewVersion.
	WithdrawnReason string

	SignedAt       time.Time
	SignerName     string
	SignerEmail    string
	SignerMethod   string
	Evidence       string // canonical JSON (SignEvidence)
	EvidenceSHA256 string

	CountersignedAt     time.Time
	CountersignerID     int64
	CountersignerName   string
	CountersignerEmail  string
	CountersignerMethod string
	CountersignEvidence string
	CountersignSHA256   string

	// From the document version (joined).
	DocSlug     string
	DocVersion  int
	DocTitle    string
	DocSHA256   string
	DocRequired bool
	DocCurrent  bool
}

// DocumentSHA256 is the hex SHA-256 of a document body's exact bytes.
func DocumentSHA256(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// CanonicalJSON encodes v (a map or struct of plain values) as JSON with
// sorted object keys, no HTML escaping and no trailing newline, and returns
// it with its hex SHA-256: the evidence of a signature.
func CanonicalJSON(v any) (string, string, error) {
	// Through a generic value: maps encode with sorted keys at every level.
	raw, err := json.Marshal(v)
	if err != nil {
		return "", "", err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return "", "", err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return "", "", err
	}
	out := strings.TrimSuffix(b.String(), "\n")
	sum := sha256.Sum256([]byte(out))
	return out, hex.EncodeToString(sum[:]), nil
}

// signTime is the evidence's form of a time: UTC, milliseconds.
func signTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// SlugFor turns a title into a document key: lower-case ASCII letters,
// digits and dashes, at most 60 characters; "document" when nothing is left.
func SlugFor(title string) string {
	repl := strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss", "Ä", "ae", "Ö", "oe", "Ü", "ue")
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(repl.Replace(title)) {
		switch {
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
			dash = false
		case b.Len() > 0 && !dash:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 60 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "document"
	}
	return s
}

// ValidSignTitle reports whether t is a title: 1 to MaxSignTitle characters
// (not bytes: the form counts characters, and a German title of 150 is
// fine), one line.
func ValidSignTitle(t string) bool {
	return strings.TrimSpace(t) != "" && utf8.RuneCountInString(t) <= MaxSignTitle && !strings.ContainsAny(t, "\r\n\x00")
}

// ValidSignName reports whether n is a typed full name: 2 to MaxSignName
// characters, one line.
func ValidSignName(n string) bool {
	n = strings.TrimSpace(n)
	l := utf8.RuneCountInString(n)
	return l >= 2 && l <= MaxSignName && !strings.ContainsAny(n, "\r\n\x00")
}

// SaveSignDocument stores a document version. slug "" makes a new document
// (its key from the title, made unique); otherwise it is the next version
// of that document (ErrNotFound when there is none) and retires the version
// before, withdrawing the pending requests for older versions in the same
// transaction (reason SignWithdrawnNewVersion; the count is in Withdrew). A
// version equal to the current one (title, body, required) is not stored
// again: the current one comes back.
func (s *Store) SaveSignDocument(ctx context.Context, slug, title, body string, required bool, by int64) (*SignDocument, error) {
	title = strings.TrimSpace(title)
	if !ValidSignTitle(title) || strings.TrimSpace(body) == "" || len(body) > MaxSignBody || strings.ContainsRune(body, 0) {
		return nil, fmt.Errorf("%w: document", ErrInvalid)
	}
	var id int64
	withdrew := 0
	err := s.Write(ctx, func(tx *Tx) error {
		withdrew = 0
		now := tx.Now()
		version := 1
		if slug == "" {
			base := SlugFor(title)
			slug = base
			for i := 2; ; i++ {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM esign_documents WHERE slug = ?`, slug).Scan(&n); err != nil {
					return err
				}
				if n == 0 {
					break
				}
				slug = base + "-" + strconv.Itoa(i)
			}
		} else {
			var curID int64
			var curTitle, curBody string
			var curReq bool
			err := tx.QueryRowContext(ctx, `SELECT id, version, title, body, required FROM esign_documents
				WHERE slug = ? AND retired_at = 0`, slug).Scan(&curID, &version, &curTitle, &curBody, &curReq)
			if err != nil {
				return notFound(err)
			}
			if curTitle == title && curBody == body && curReq == required {
				id = curID
				return nil
			}
			version++
			if _, err := tx.ExecContext(ctx, `UPDATE esign_documents SET retired_at = ? WHERE id = ?`, now, curID); err != nil {
				return err
			}
			// Nobody can sign a retired version: its open requests end here.
			res, err := tx.ExecContext(ctx, `UPDATE esign_requests SET status = 'withdrawn', withdrawn_at = ?, withdrawn_reason = ?
				WHERE status = 'pending' AND document_id IN (SELECT id FROM esign_documents WHERE slug = ? AND retired_at <> 0)`,
				now, SignWithdrawnNewVersion, slug)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			withdrew = int(n)
		}
		var createdBy any
		if by > 0 {
			createdBy = by
		}
		return tx.QueryRowContext(ctx, `INSERT INTO esign_documents (slug, version, title, body, sha256, required, created_at, created_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, slug, version, title, body, DocumentSHA256(body), b2i(required), now, createdBy).Scan(&id)
	})
	if err != nil {
		return nil, err
	}
	d, err := s.SignDocumentByID(ctx, id)
	if err != nil {
		return nil, err
	}
	d.Withdrew = withdrew
	return d, nil
}

const signDocCols = `id, slug, version, title, sha256, required, created_at, coalesce(created_by, 0), retired_at`

func scanSignDocument(sc interface{ Scan(...any) error }, extra ...any) (*SignDocument, error) {
	var d SignDocument
	var created, retired int64
	if err := sc.Scan(append([]any{&d.ID, &d.Slug, &d.Version, &d.Title, &d.SHA256, &d.Required, &created, &d.CreatedBy, &retired}, extra...)...); err != nil {
		return nil, notFound(err)
	}
	d.CreatedAt, d.RetiredAt = msTime(created), msTime(retired)
	return &d, nil
}

// SignDocumentByID returns a document version with its body.
func (s *Store) SignDocumentByID(ctx context.Context, id int64) (*SignDocument, error) {
	var body string
	d, err := scanSignDocument(s.r.QueryRowContext(ctx, `SELECT `+signDocCols+`, body FROM esign_documents WHERE id = ?`, id), &body)
	if err != nil {
		return nil, err
	}
	d.Body = body
	return d, nil
}

// SignDocuments returns every version of every document without bodies:
// by slug, the newest version first.
func (s *Store) SignDocuments(ctx context.Context) ([]*SignDocument, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+signDocCols+` FROM esign_documents ORDER BY slug, version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SignDocument{}
	for rows.Next() {
		d, err := scanSignDocument(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CreateSignRequest asks userID to sign document version docID, which must
// be current (else ErrSignChanged). A pending request for the same version
// is ErrExists, a signed or countersigned one ErrSignDone; a suspended
// account ErrInvalid.
func (s *Store) CreateSignRequest(ctx context.Context, docID, userID, by int64) (*SignRequest, error) {
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		var retired int64
		if err := tx.QueryRowContext(ctx, `SELECT retired_at FROM esign_documents WHERE id = ?`, docID).Scan(&retired); err != nil {
			return notFound(err)
		}
		if retired != 0 {
			return ErrSignChanged
		}
		var email, status string
		if err := tx.QueryRowContext(ctx, `SELECT email, status FROM users WHERE id = ?`, userID).Scan(&email, &status); err != nil {
			return notFound(err)
		}
		if status != UserActive {
			return fmt.Errorf("%w: the account is not active", ErrInvalid)
		}
		var pending, signed int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status = 'pending'),
			count(*) FILTER (WHERE status IN ('signed', 'countersigned'))
			FROM esign_requests WHERE document_id = ? AND user_id = ?`, docID, userID).Scan(&pending, &signed); err != nil {
			return err
		}
		if signed > 0 {
			return ErrSignDone
		}
		if pending > 0 {
			return fmt.Errorf("%w: a request for this document is already open", ErrExists)
		}
		var requestedBy any
		if by > 0 {
			requestedBy = by
		}
		return tx.QueryRowContext(ctx, `INSERT INTO esign_requests (document_id, user_id, email, requested_by, requested_at)
			VALUES (?, ?, ?, ?, ?) RETURNING id`, docID, userID, email, requestedBy, tx.Now()).Scan(&id)
	})
	if err != nil {
		return nil, err
	}
	return s.SignRequestByID(ctx, id)
}

// WithdrawSignRequest withdraws a pending request (else ErrSignState).
func (s *Store) WithdrawSignRequest(ctx context.Context, id int64) (*SignRequest, error) {
	err := s.Write(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE esign_requests SET status = 'withdrawn', withdrawn_at = ?, withdrawn_reason = ?
			WHERE id = ? AND status = 'pending'`, tx.Now(), SignWithdrawnByOwner, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var st string
			if err := tx.QueryRowContext(ctx, `SELECT status FROM esign_requests WHERE id = ?`, id).Scan(&st); err != nil {
				return notFound(err)
			}
			return ErrSignState
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.SignRequestByID(ctx, id)
}

const signReqCols = `r.id, r.document_id, coalesce(r.user_id, 0), r.email, coalesce(r.requested_by, 0), r.requested_at, r.status, r.withdrawn_at, r.withdrawn_reason,
	r.signed_at, r.signer_name, r.signer_email, r.signer_method, r.evidence, r.evidence_sha256,
	r.countersigned_at, coalesce(r.countersigner_id, 0), r.countersigner_name, r.countersigner_email, r.countersigner_method,
	r.countersign_evidence, r.countersign_sha256,
	d.slug, d.version, d.title, d.sha256, d.required, d.retired_at = 0
	FROM esign_requests r JOIN esign_documents d ON d.id = r.document_id`

func scanSignRequest(sc interface{ Scan(...any) error }) (*SignRequest, error) {
	var q SignRequest
	var requested, withdrawn, signed, countersigned int64
	err := sc.Scan(&q.ID, &q.DocumentID, &q.UserID, &q.Email, &q.RequestedBy, &requested, &q.Status, &withdrawn, &q.WithdrawnReason,
		&signed, &q.SignerName, &q.SignerEmail, &q.SignerMethod, &q.Evidence, &q.EvidenceSHA256,
		&countersigned, &q.CountersignerID, &q.CountersignerName, &q.CountersignerEmail, &q.CountersignerMethod,
		&q.CountersignEvidence, &q.CountersignSHA256,
		&q.DocSlug, &q.DocVersion, &q.DocTitle, &q.DocSHA256, &q.DocRequired, &q.DocCurrent)
	if err != nil {
		return nil, notFound(err)
	}
	q.RequestedAt, q.WithdrawnAt, q.SignedAt, q.CountersignedAt = msTime(requested), msTime(withdrawn), msTime(signed), msTime(countersigned)
	return &q, nil
}

// SignRequestByID returns a request.
func (s *Store) SignRequestByID(ctx context.Context, id int64) (*SignRequest, error) {
	return scanSignRequest(s.r.QueryRowContext(ctx, `SELECT `+signReqCols+` WHERE r.id = ?`, id))
}

// SignRequests returns requests, newest first: every one (userID 0) or
// those of one account. Withdrawn ones only with withdrawn.
func (s *Store) SignRequests(ctx context.Context, userID int64, withdrawn bool) ([]*SignRequest, error) {
	q := `SELECT ` + signReqCols + ` WHERE 1 = 1`
	var args []any
	if userID > 0 {
		q += ` AND r.user_id = ?`
		args = append(args, userID)
	}
	if !withdrawn {
		q += ` AND r.status <> 'withdrawn'`
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY r.requested_at DESC, r.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SignRequest{}
	for rows.Next() {
		r, err := scanSignRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SignInput is a signature or countersignature as given.
type SignInput struct {
	Name   string // typed full name
	Email  string // the account's address now
	Method string // SignMethodPassword or SignMethodKey
	// Lang is the language of the confirmation the signer ticked, a key of
	// SignStatements (signatures only; a countersignature has none).
	Lang string
}

func (in *SignInput) check() error {
	in.Name = strings.TrimSpace(in.Name)
	if !ValidSignName(in.Name) || in.Email == "" || (in.Method != SignMethodPassword && in.Method != SignMethodKey) {
		return fmt.Errorf("%w: signature", ErrInvalid)
	}
	return nil
}

// Sign records userID's signature on request id. The request must be the
// user's and pending (else ErrNotFound / ErrSignState), its document
// version still current and docSHA256 (the hash the signer was shown) the
// stored one (else ErrSignChanged). The evidence (canonical JSON of the
// request, document, hash, signer with account id, the confirmation ticked
// with its language, and time) and its SHA-256 are stored with it. An
// unknown in.Lang is ErrInvalid.
func (s *Store) Sign(ctx context.Context, id, userID int64, docSHA256 string, in SignInput) (*SignRequest, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	statement, ok := SignStatements[in.Lang]
	if !ok {
		return nil, fmt.Errorf("%w: confirmation language", ErrInvalid)
	}
	err := s.Write(ctx, func(tx *Tx) error {
		r, err := scanSignRequest(tx.QueryRowContext(ctx, `SELECT `+signReqCols+` WHERE r.id = ? AND r.user_id = ?`, id, userID))
		if err != nil {
			return err
		}
		if r.Status != SignPending {
			return ErrSignState
		}
		if !r.DocCurrent || !strings.EqualFold(strings.TrimSpace(docSHA256), r.DocSHA256) {
			return ErrSignChanged
		}
		now := tx.Now()
		ev, sum, err := CanonicalJSON(map[string]any{
			"type": "uplance-mail-signature", "request": r.ID,
			"document":     map[string]any{"slug": r.DocSlug, "version": r.DocVersion, "title": r.DocTitle, "sha256": r.DocSHA256},
			"signer":       map[string]any{"name": in.Name, "email": in.Email, "method": in.Method, "userId": userID},
			"confirmation": map[string]any{"lang": in.Lang, "text": statement},
			"signedAt":     signTime(now),
		})
		if err != nil {
			return err
		}
		return tx.execOne(ctx, `UPDATE esign_requests SET status = 'signed', signed_at = ?, signer_name = ?, signer_email = ?,
			signer_method = ?, evidence = ?, evidence_sha256 = ? WHERE id = ? AND status = 'pending'`,
			now, in.Name, in.Email, in.Method, ev, sum, id)
	})
	if err != nil {
		return nil, err
	}
	return s.SignRequestByID(ctx, id)
}

// Countersign records the owner's countersignature on signed request id
// (else ErrSignState). Its evidence includes the signature's evidence hash.
func (s *Store) Countersign(ctx context.Context, id, ownerID int64, in SignInput) (*SignRequest, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	err := s.Write(ctx, func(tx *Tx) error {
		r, err := scanSignRequest(tx.QueryRowContext(ctx, `SELECT `+signReqCols+` WHERE r.id = ?`, id))
		if err != nil {
			return err
		}
		if r.Status != SignSigned {
			return ErrSignState
		}
		now := tx.Now()
		ev, sum, err := CanonicalJSON(map[string]any{
			"type": "uplance-mail-countersignature", "request": r.ID,
			"signatureSha256": r.EvidenceSHA256,
			"countersigner":   map[string]any{"name": in.Name, "email": in.Email, "method": in.Method},
			"countersignedAt": signTime(now),
		})
		if err != nil {
			return err
		}
		return tx.execOne(ctx, `UPDATE esign_requests SET status = 'countersigned', countersigned_at = ?, countersigner_id = ?,
			countersigner_name = ?, countersigner_email = ?, countersigner_method = ?, countersign_evidence = ?, countersign_sha256 = ?
			WHERE id = ? AND status = 'signed'`, now, ownerID, in.Name, in.Email, in.Method, ev, sum, id)
	})
	if err != nil {
		return nil, err
	}
	return s.SignRequestByID(ctx, id)
}

// MissingSignatures returns the current versions of the documents flagged
// required that userID has no countersigned signature of: empty when the
// account may get a team role.
func (s *Store) MissingSignatures(ctx context.Context, userID int64) ([]*SignDocument, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+signDocCols+` FROM esign_documents d
		WHERE d.retired_at = 0 AND d.required = 1 AND NOT EXISTS (SELECT 1 FROM esign_requests r
			WHERE r.document_id = d.id AND r.user_id = ? AND r.status = 'countersigned')
		ORDER BY d.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SignDocument{}
	for rows.Next() {
		d, err := scanSignDocument(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RequiredSignDocuments counts the current versions flagged required.
func (s *Store) RequiredSignDocuments(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM esign_documents WHERE retired_at = 0 AND required = 1`).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}
