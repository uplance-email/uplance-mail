package accounts_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

type signDoc struct {
	ID       int64
	Slug     string
	Version  int
	SHA256   string
	Required bool
	Body     *string
}

type signReq struct {
	ID                int64
	Status            string
	WithdrawnReason   string
	UserID            int64
	Email             string
	Role              string
	SignerName        string
	SignerEmail       string
	SignerMethod      string
	EvidenceSHA256    string
	CountersignSHA256 string
	Document          struct {
		ID      int64
		Version int
		SHA256  string
	}
}

type signProof struct {
	Request             signReq
	Body                string
	Evidence            string
	CountersignEvidence string
	Statements          map[string]string
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

func wantErr(t *testing.T, what string, c *apptest.Client, method, path string, body any, status int, code string) apptest.APIError {
	t.Helper()
	var e apptest.APIError
	if got := c.Do(method, path, body, nil, &e); got != status || (code != "" && e.Error.Code != code) {
		t.Fatalf("%s: %s %s = %d %q %+v, want %d %q", what, method, path, got, e.Error.Code, e.Error, status, code)
	}
	return e
}

func TestESignFlow(t *testing.T) {
	env, out := start(t)
	ctx := context.Background()
	owner := env.Admin("owner@uplance.test", pw)
	admin := env.Admin("admin@uplance.test", pw)
	ann := env.User("ann@uplance.test", pw)
	if _, err := env.App.Store.SetStaffRole(ctx, owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	asOwner, asAdmin, asAnn := env.Login("owner@uplance.test", pw), env.Login("admin@uplance.test", pw), env.Login("ann@uplance.test", pw)
	setRole := func(c *apptest.Client, u *store.User, role string) (int, apptest.APIError) {
		var e apptest.APIError
		code := c.Do(http.MethodPut, "/api/admin/users/"+id(u.ID)+"/role", map[string]string{"role": role}, nil, &e)
		return code, e
	}

	// Documents are the owner's alone.
	wantErr(t, "admin lists documents", asAdmin, http.MethodGet, "/api/admin/documents", nil, http.StatusForbidden, "")
	wantErr(t, "admin creates a document", asAdmin, http.MethodPost, "/api/admin/documents", map[string]any{"title": "X", "body": "Y"}, http.StatusForbidden, "")
	wantErr(t, "title too long", asOwner, http.MethodPost, "/api/admin/documents",
		map[string]any{"title": strings.Repeat("t", 201), "body": "Y"}, http.StatusUnprocessableEntity, "validation_failed")
	wantErr(t, "body too large", asOwner, http.MethodPost, "/api/admin/documents",
		map[string]any{"title": "T", "body": strings.Repeat("x", 200<<10+1)}, http.StatusUnprocessableEntity, "validation_failed")

	// Without a required document a role is given as before.
	if code, e := setRole(asAdmin, ann, "support"); code != http.StatusOK {
		t.Fatalf("support without required documents: %d %+v", code, e)
	}
	if code, _ := setRole(asAdmin, ann, "none"); code != http.StatusOK {
		t.Fatalf("take support: %d", code)
	}

	var doc signDoc
	body := "# Verpflichtung\n\nIch wahre das **Fernmeldegeheimnis**."
	if code := asOwner.Post("/api/admin/documents", map[string]any{"title": "Verpflichtung", "body": body, "required": true}, &doc); code != http.StatusCreated ||
		doc.Version != 1 || !doc.Required || doc.Body == nil || *doc.Body != body {
		t.Fatalf("create: %d %+v", code, doc)
	}

	// Now the role needs the signature, and existing staff keep theirs.
	e := wantErr(t, "role without signature", asAdmin, http.MethodPut, "/api/admin/users/"+id(ann.ID)+"/role", map[string]string{"role": "support"},
		http.StatusConflict, "signature_required")
	if !strings.Contains(e.Error.Message, "Verpflichtung (v1)") {
		t.Fatalf("message %q", e.Error.Message)
	}
	var team struct {
		RequiredDocuments int
		Members           []struct {
			Email            string
			MissingDocuments []string
		}
	}
	if asOwner.Get("/api/admin/team", &team); team.RequiredDocuments != 1 || len(team.Members) != 2 || len(team.Members[1].MissingDocuments) != 1 {
		t.Fatalf("team %+v", team)
	}
	// Taking a role away and stepping down are not held up.
	admin2 := env.Admin("admin2@uplance.test", pw)
	if code, e := setRole(asOwner, admin2, "support"); code != http.StatusOK {
		t.Fatalf("admin steps down to support: %d %+v", code, e)
	}

	// The request: mailed to Ann, shown to her.
	wantErr(t, "admin asks", asAdmin, http.MethodPost, "/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID}, http.StatusForbidden, "")
	var q signReq
	if code := asOwner.Post("/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID}, &q); code != http.StatusCreated || q.Status != "pending" {
		t.Fatalf("request: %d %+v", code, q)
	}
	if out.count("ann@uplance.test") != 1 {
		t.Fatal("no request mail")
	}
	wantErr(t, "asked twice", asOwner, http.MethodPost, "/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID},
		http.StatusConflict, "already_requested")
	var mine []signReq
	if asAnn.Get("/api/account/documents", &mine); len(mine) != 1 || mine[0].ID != q.ID {
		t.Fatalf("mine %+v", mine)
	}
	var proof signProof
	if code := asAnn.Get("/api/account/documents/"+id(q.ID), &proof); code != http.StatusOK || proof.Body != body || proof.Request.Document.SHA256 != doc.SHA256 ||
		proof.Statements["de"] != store.SignStatements["de"] || proof.Statements["en"] != store.SignStatements["en"] {
		t.Fatalf("open: %d %+v", code, proof)
	}
	wantErr(t, "someone else's request", asOwner, http.MethodGet, "/api/account/documents/"+id(q.ID), nil, http.StatusNotFound, "")

	signPath := "/api/account/documents/" + id(q.ID) + "/sign"
	good := map[string]any{"sha256": doc.SHA256, "read": true, "lang": "de", "name": "Ann Example", "password": pw}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range good {
			m[kk] = vv
		}
		m[k] = v
		return m
	}
	wantErr(t, "not ticked", asAnn, http.MethodPost, signPath, with("read", false), http.StatusUnprocessableEntity, "validation_failed")
	if e := wantErr(t, "unknown language", asAnn, http.MethodPost, signPath, with("lang", "fr"), http.StatusUnprocessableEntity, "validation_failed"); e.Error.Fields["lang"] == "" {
		t.Fatalf("unknown language: %+v", e)
	}
	wantErr(t, "no name", asAnn, http.MethodPost, signPath, with("name", " "), http.StatusUnprocessableEntity, "validation_failed")
	wantErr(t, "name on two lines", asAnn, http.MethodPost, signPath, with("name", "Ann\nExample"), http.StatusUnprocessableEntity, "validation_failed")
	wantErr(t, "hash mismatch", asAnn, http.MethodPost, signPath, with("sha256", strings.Repeat("0", 64)), http.StatusConflict, "document_changed")
	if e := wantErr(t, "wrong password", asAnn, http.MethodPost, signPath, with("password", "wrong password here"),
		http.StatusUnprocessableEntity, "validation_failed"); e.Error.FieldCodes["password"] != "current_password_wrong" {
		t.Fatalf("wrong password: %+v", e)
	}
	wantErr(t, "someone else signs", asOwner, http.MethodPost, signPath, good, http.StatusNotFound, "")

	var signed signReq
	if code := asAnn.Post(signPath, good, &signed); code != http.StatusOK || signed.Status != "signed" || signed.SignerName != "Ann Example" ||
		signed.SignerEmail != "ann@uplance.test" || signed.SignerMethod != "password" || len(signed.EvidenceSHA256) != 64 {
		t.Fatalf("sign: %d %+v", code, signed)
	}
	wantErr(t, "signed twice", asAnn, http.MethodPost, signPath, good, http.StatusConflict, "not_pending")
	wantErr(t, "asked after signing", asOwner, http.MethodPost, "/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID},
		http.StatusConflict, "already_signed")
	// The evidence holds the account id and the confirmation ticked, in its language.
	proof = signProof{}
	if asAnn.Get("/api/account/documents/"+id(q.ID), &proof); !strings.Contains(proof.Evidence, `"userId":`+id(ann.ID)) ||
		!strings.Contains(proof.Evidence, `"confirmation":{"lang":"de","text":"`+store.SignStatements["de"]+`"}`) || proof.Statements != nil {
		t.Fatalf("evidence %s, statements %v", proof.Evidence, proof.Statements)
	}
	wantErr(t, "withdraw a signature", asOwner, http.MethodPost, "/api/admin/signatures/"+id(q.ID)+"/withdraw", nil, http.StatusConflict, "not_pending")

	// Signed but not countersigned: still no role.
	wantErr(t, "role before countersign", asAdmin, http.MethodPut, "/api/admin/users/"+id(ann.ID)+"/role", map[string]string{"role": "support"},
		http.StatusConflict, "signature_required")

	csPath := "/api/admin/signatures/" + id(q.ID) + "/countersign"
	wantErr(t, "admin countersigns", asAdmin, http.MethodPost, csPath, map[string]any{"name": "Adam", "password": pw}, http.StatusForbidden, "")
	wantErr(t, "countersign wrong password", asOwner, http.MethodPost, csPath, map[string]any{"name": "Olga Owner", "password": "nope nope nope"},
		http.StatusUnprocessableEntity, "validation_failed")
	var cs signReq
	if code := asOwner.Post(csPath, map[string]any{"name": "Olga Owner", "password": pw}, &cs); code != http.StatusOK || cs.Status != "countersigned" || len(cs.CountersignSHA256) != 64 {
		t.Fatalf("countersign: %d %+v", code, cs)
	}
	wantErr(t, "countersign twice", asOwner, http.MethodPost, csPath, map[string]any{"name": "Olga Owner", "password": pw}, http.StatusConflict, "not_pending")
	wantErr(t, "asked after the countersignature", asOwner, http.MethodPost, "/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID},
		http.StatusConflict, "already_signed")

	if code, e := setRole(asAdmin, ann, "support"); code != http.StatusOK {
		t.Fatalf("support after countersignature: %d %+v", code, e)
	}

	// The owner's proof and list.
	if code := asOwner.Get("/api/admin/signatures/"+id(q.ID), &proof); code != http.StatusOK || proof.Request.Role != "support" ||
		!strings.Contains(proof.Evidence, `"name":"Ann Example"`) || !strings.Contains(proof.CountersignEvidence, signed.EvidenceSHA256) {
		t.Fatalf("proof: %d %+v", code, proof)
	}
	var all []signReq
	if asOwner.Get("/api/admin/signatures", &all); len(all) != 1 || all[0].Role != "support" {
		t.Fatalf("list %+v", all)
	}

	// A new version: the old signature stays, the role is not taken, but a
	// new role needs the new version signed. An open request for the old
	// version is withdrawn with it, for the owner and the signer alike.
	var open signReq
	if code := asOwner.Post("/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": admin.ID}, &open); code != http.StatusCreated {
		t.Fatalf("request for admin: %d", code)
	}
	var v2 struct {
		signDoc
		WithdrewRequests int
	}
	if code := asOwner.Post("/api/admin/documents/"+doc.Slug+"/versions", map[string]any{"title": "Verpflichtung", "body": body + "\n\nNeu.", "required": true}, &v2); code != http.StatusCreated ||
		v2.Version != 2 || v2.WithdrewRequests != 1 {
		t.Fatalf("v2: %d %+v", code, v2)
	}
	if asOwner.Get("/api/admin/signatures", &all); len(all) != 1 || all[0].ID != q.ID {
		t.Fatalf("open list after a new version %+v", all)
	}
	var old signProof
	if code := asAdmin.Get("/api/account/documents/"+id(open.ID), &old); code != http.StatusOK || old.Request.Status != "withdrawn" ||
		old.Request.WithdrawnReason != "new_version" || old.Statements != nil {
		t.Fatalf("signer's view of the old request: %d %+v", code, old.Request)
	}
	wantErr(t, "sign the old version", asAdmin, http.MethodPost, "/api/account/documents/"+id(open.ID)+"/sign",
		map[string]any{"sha256": doc.SHA256, "read": true, "lang": "en", "name": "Adam Admin", "password": pw}, http.StatusConflict, "not_pending")
	if code, e := setRole(asAdmin, ann, "moderator"); code != http.StatusConflict || e.Error.Code != "signature_required" {
		t.Fatalf("moderator with the old version signed: %d %+v", code, e)
	}
	if code, _ := setRole(asAdmin, ann, "none"); code != http.StatusOK {
		t.Fatalf("take the role: %d", code)
	}

	// Withdrawn: the signer cannot sign it any more.
	var q2 signReq
	if code := asOwner.Post("/api/admin/signatures", map[string]any{"documentId": v2.ID, "userId": ann.ID}, &q2); code != http.StatusCreated {
		t.Fatalf("request v2: %d", code)
	}
	wantErr(t, "request old version", asOwner, http.MethodPost, "/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": admin.ID},
		http.StatusConflict, "document_changed")
	if code := asOwner.Post("/api/admin/signatures/"+id(q2.ID)+"/withdraw", nil, nil); code != http.StatusOK {
		t.Fatalf("withdraw: %d", code)
	}
	wantErr(t, "sign withdrawn", asAnn, http.MethodPost, "/api/account/documents/"+id(q2.ID)+"/sign", with("sha256", v2.SHA256), http.StatusConflict, "not_pending")

	// The account goes; the signature stays, with the name and address.
	if code := asOwner.Delete("/api/admin/users/" + id(ann.ID)); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("delete ann: %d", code)
	}
	proof = signProof{}
	if code := asOwner.Get("/api/admin/signatures/"+id(q.ID), &proof); code != http.StatusOK || proof.Request.UserID != 0 ||
		proof.Request.SignerName != "Ann Example" || proof.Request.SignerEmail != "ann@uplance.test" || proof.Request.Status != "countersigned" {
		t.Fatalf("proof after deletion: %d %+v", code, proof.Request)
	}
}

// A sign-in v2 account signs with the auth key, not the password.
func TestESignV2(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	owner := env.Admin("owner@uplance.test", pw)
	if _, err := env.App.Store.SetStaffRole(ctx, owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	u := env.User("vera@uplance.test", pw)
	login(t, env, u.AccountNumber, pw)
	c, _, bk := signInV2(t, env, u.AccountNumber, pw)
	asOwner := env.Login("owner@uplance.test", pw)
	var doc signDoc
	asOwner.Post("/api/admin/documents", map[string]any{"title": "Doc", "body": "Text"}, &doc)
	var q signReq
	if code := asOwner.Post("/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": u.ID}, &q); code != http.StatusCreated {
		t.Fatalf("request: %d", code)
	}
	path := "/api/account/documents/" + id(q.ID) + "/sign"
	wantErr(t, "password on v2", c, http.MethodPost, path, map[string]any{"sha256": doc.SHA256, "read": true, "lang": "en", "name": "Vera V", "password": pw},
		http.StatusUnprocessableEntity, "validation_failed")
	var signed signReq
	if code := c.Post(path, map[string]any{"sha256": doc.SHA256, "read": true, "lang": "en", "name": "Vera V", "authKey": bk.authKey}, &signed); code != http.StatusOK ||
		signed.SignerMethod != "key" {
		t.Fatalf("sign: %d %+v", code, signed)
	}
}

// The request mail is in the signer's language, never the owner's browser
// language; validation messages carry field codes for the web app's words.
func TestESignRequestMailLanguageAndFieldCodes(t *testing.T) {
	env, out := start(t)
	ctx := context.Background()
	owner := env.Admin("owner@uplance.test", pw)
	if _, err := env.App.Store.SetStaffRole(ctx, owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	ann := env.User("ann@uplance.test", pw)
	bob := env.User("bob@uplance.test", pw)
	asOwner, asBob := env.Login("owner@uplance.test", pw), env.Login("bob@uplance.test", pw)
	asOwner.HTTP.Transport = langTransport{lang: "en-US,en;q=0.9", next: asOwner.HTTP.Transport}
	if code := asBob.Put("/api/settings/preferences", map[string]any{"language": "en"}, nil); code != http.StatusOK {
		t.Fatalf("language: %d", code)
	}

	e := wantErr(t, "umlaut title over the limit", asOwner, http.MethodPost, "/api/admin/documents",
		map[string]any{"title": strings.Repeat("Ä", 201), "body": " "}, http.StatusUnprocessableEntity, "validation_failed")
	if e.Error.FieldCodes["title"] != "sign_title" || e.Error.FieldCodes["body"] != "sign_body" {
		t.Fatalf("field codes %+v", e.Error)
	}
	var doc signDoc
	if code := asOwner.Post("/api/admin/documents", map[string]any{"title": "Verpflichtung " + strings.Repeat("ä", 150), "body": "Text"}, &doc); code != http.StatusCreated {
		t.Fatalf("150 umlauts in a title: %d", code)
	}
	mailTo := func(to string) sentMail {
		t.Helper()
		out.mu.Lock()
		defer out.mu.Unlock()
		for _, m := range out.sent {
			if m.To == to {
				return m
			}
		}
		t.Fatalf("no mail to %s", to)
		return sentMail{}
	}
	var qa, qb signReq
	asOwner.Post("/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": ann.ID}, &qa)
	asOwner.Post("/api/admin/signatures", map[string]any{"documentId": doc.ID, "userId": bob.ID}, &qb)
	if s := subjectOf(mailTo("ann@uplance.test")); !strings.HasPrefix(s, "Bitte unterschreiben: ") {
		t.Fatalf("no language set, owner's browser English: want German, got %q", s)
	}
	if s := subjectOf(mailTo("bob@uplance.test")); !strings.HasPrefix(s, "Please sign: ") {
		t.Fatalf("signer chose English: got %q", s)
	}

	e = wantErr(t, "unticked, no name", asBob, http.MethodPost, "/api/account/documents/"+id(qb.ID)+"/sign",
		map[string]any{"sha256": doc.SHA256, "read": false, "name": "Ö", "password": pw}, http.StatusUnprocessableEntity, "validation_failed")
	if e.Error.FieldCodes["read"] != "sign_read" || e.Error.FieldCodes["name"] != "sign_name" {
		t.Fatalf("field codes %+v", e.Error)
	}
}
