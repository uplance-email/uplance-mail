package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

func TestSettingCLI(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "boss@example.test", "-password", "purple meadow engine 3")

	cmd(0, "setting", "set", "discord.role_team", "1575307607101407316")
	cmd(0, "setting", "set", "discord.role_moderator", "1575307608854761622")
	if out := cmd(1, "setting", "set", "discord.role_support", "1575307608854761622"); !strings.Contains(out, "already uses") {
		t.Errorf("duplicate role id: %s", out)
	}
	cmd(1, "setting", "set", "discord.role_support", "not-a-number")
	cmd(1, "setting", "set", "no.such.key", "1")
	cmd(0, "setting", "set", "discord.role_support", "") // none
	if out := cmd(0, "setting", "get", "discord.role_team"); strings.TrimSpace(out) != "1575307607101407316" {
		t.Errorf("get: %q", out)
	}
	if out := cmd(0, "setting", "list"); !strings.Contains(out, "discord.role_moderator") || !strings.Contains(out, "1575307608854761622") {
		t.Errorf("list: %s", out)
	}

	// Custom plans: an https booking page, a plain address.
	cmd(1, "setting", "set", "sales.booking_url", "http://cal.example.test/sales")
	cmd(1, "setting", "set", "sales.email", "not an address")
	cmd(0, "setting", "set", "sales.booking_url", "https://cal.example.test/sales")
	cmd(0, "setting", "set", "sales.email", "sales@example.test")
	if out := cmd(0, "setting", "get", "sales.booking_url"); strings.TrimSpace(out) != "https://cal.example.test/sales" {
		t.Errorf("sales get: %q", out)
	}

	// MTA-STS: a field of the domains.security JSON; the new TXT id is shown.
	cmd(1, "setting", "set", "domains.mta_sts_mode", "strict")
	if out := cmd(0, "setting", "set", "domains.mta_sts_mode", "enforce"); !strings.Contains(out, "mode: enforce") || !strings.Contains(out, "v=STSv1; id=") {
		t.Errorf("mta-sts set: %s", out)
	}
	if out := cmd(0, "setting", "get", "domains.mta_sts_mode"); strings.TrimSpace(out) != "enforce" {
		t.Errorf("mta-sts get: %q", out)
	}

	// The staff two-factor rule: not without an owner, not before the
	// owner has two-factor sign-in.
	if out := cmd(1, "setting", "set", "auth.require_2fa_admins", "1"); !strings.Contains(out, "owner") {
		t.Errorf("rule without owner: %s", out)
	}
	cmd(0, "user", "role", "boss@example.test", "owner")
	if out := cmd(1, "setting", "set", "auth.require_2fa_admins", "1"); !strings.Contains(out, "two-factor") {
		t.Errorf("rule before the owner's 2FA: %s", out)
	}
	func() {
		st, err := store.Open(context.Background(), store.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		boss, _ := st.UserByEmail(context.Background(), "boss@example.test")
		err = st.Write(context.Background(), func(tx *store.Tx) error {
			_, err := tx.ExecContext(context.Background(), `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', 1, 1)`, boss.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}()
	cmd(0, "setting", "set", "auth.require_2fa_admins", "1")
	cmd(0, "setting", "set", "auth.require_2fa_admins", "0")
}

// dav.seal: 0 or 1, audited, and the answer says what follows: what the
// background job still has to seal and which app passwords stop working
// for CardDAV/CalDAV (counts only).
func TestSettingDAVSeal(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "keyed@example.test", "-password", "silver orchard bicycle 9")
	cmd(0, "user", "add", "plain@example.test", "-password", "copper window falcon 5")

	// keyed has a key, a plaintext address book with one card and an app
	// password without a key slot; plain has no key (not counted).
	ctx := context.Background()
	func() {
		st, err := store.Open(ctx, store.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		keyed, _ := st.UserByEmail(ctx, "keyed@example.test")
		plain, _ := st.UserByEmail(ctx, "plain@example.test")
		nk, err := crypt.GenerateKey(keyed.ID, 1, "", keyed.Email, crypt.NewAK(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		err = st.Write(ctx, func(tx *store.Tx) error {
			if err := tx.InsertUserKey(ctx, &store.UserKey{UserID: keyed.ID, Generation: 1, Fingerprint: nk.Fingerprint,
				Public: nk.Public, SealedPrivate: nk.SealedPrivate}); err != nil {
				return err
			}
			for _, u := range []*store.User{keyed, plain} {
				res, err := tx.ExecContext(ctx, `INSERT INTO dav_collections (user_id, kind, name, display_name, created_at, updated_at)
					VALUES (?, 'addressbook', 'contacts', 'Contacts', 1, 1)`, u.ID)
				if err != nil {
					return err
				}
				coll, _ := res.LastInsertId()
				if _, err := tx.ExecContext(ctx, `INSERT INTO dav_objects (collection_id, user_id, name, uid, component, etag, data, size,
					modseq, created_at, updated_at) VALUES (?, ?, 'a.vcf', 'a', 'VCARD', 'e', 'BEGIN:VCARD', 11, 1, 1, 1)`, coll, u.ID); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO app_passwords (user_id, name, secret_hash, created_at)
					VALUES (?, 'old phone', ?, 1)`, u.ID, "hash-"+u.Email); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}()

	cmd(1, "setting", "set", "dav.seal", "yes")
	cmd(1, "setting", "set", "dav.seal", "on")
	out := cmd(0, "setting", "set", "dav.seal", "1")
	for _, want := range []string{`dav.seal = "1"`, "1 object and 1 address book/calendar name of 1 user is still plaintext",
		"1 app password of 1 user;", "need a new app password", "Users without a key are not affected",
		"the objects still to seal take 11 B now", "sealed (+", "1 user). Against the limit of 200.0 MiB",
		"0 users would end up over it and 0 over 1.5 times it", "Only after that VACUUM"} {
		if !strings.Contains(out, want) {
			t.Errorf("set 1: no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "keyed@example.test") || strings.Contains(out, "plain@example.test") {
		t.Errorf("set 1 names users:\n%s", out)
	}
	if got := cmd(0, "setting", "get", "dav.seal"); strings.TrimSpace(got) != "1" {
		t.Errorf("get: %q", got)
	}
	if got := cmd(0, "setting", "list"); !strings.Contains(got, "dav.seal") || !strings.Contains(got, "seal contacts and calendars") {
		t.Errorf("list: %s", got)
	}
	if out := cmd(0, "setting", "set", "dav.seal", "0"); !strings.Contains(out, "is off") || !strings.Contains(out, "stays sealed") {
		t.Errorf("set 0: %s", out)
	}

	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.Reader().QueryContext(ctx, `SELECT actor, detail FROM audit_log WHERE action = 'setting.set' AND target = 'dav.seal' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var actor, detail string
		if err := rows.Scan(&actor, &detail); err != nil {
			t.Fatal(err)
		}
		if actor != "cli" {
			t.Errorf("audit actor %q", actor)
		}
		details = append(details, detail)
	}
	if len(details) != 2 || !strings.Contains(details[0], `"to":"1"`) || !strings.Contains(details[1], `"from":"1"`) ||
		!strings.Contains(details[1], `"to":"0"`) {
		t.Errorf("audit: %v", details)
	}
}
