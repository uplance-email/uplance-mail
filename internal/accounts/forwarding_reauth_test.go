package accounts_test

import (
	"net/http"
	"testing"
)

// Adding a forwarding target needs the password and, while 2FA is on, a
// second factor: a stolen session alone must not redirect the mail.
// Turning forwarding off or removing a target needs neither.
func TestForwardingNeedsReauthToAdd(t *testing.T) {
	env, _, clk := startTwoFA(t)
	env.User(tfaUser, pw)
	w := signIn(t, env, hostMain, tfaUser, pw)
	put := func(body map[string]any) (int, map[string]string, map[string]string) {
		t.Helper()
		status, e := w.do(http.MethodPut, "/api/settings/forwarding", body, nil)
		return status, e.Error.Fields, e.Error.FieldCodes
	}
	add := map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"one@elsewhere.test"}}

	if status, fields, _ := put(add); status != http.StatusUnprocessableEntity || fields["password"] == "" {
		t.Fatalf("add without the password: %d %+v", status, fields)
	}
	add["password"] = "not the password"
	if status, fields, _ := put(add); status != http.StatusUnprocessableEntity || fields["password"] == "" {
		t.Fatalf("add with a wrong password: %d %+v", status, fields)
	}
	add["password"] = pw
	if status, fields, _ := put(add); status != http.StatusOK {
		t.Fatalf("add with the password: %d %+v", status, fields)
	}
	// Keeping the same targets (a switch flipped) needs nothing.
	if status, fields, _ := put(map[string]any{"enabled": false, "keepCopy": true, "targets": []string{"one@elsewhere.test"}}); status != http.StatusOK {
		t.Fatalf("switch off: %d %+v", status, fields)
	}

	// With 2FA on, the password alone is not enough.
	secret, _ := enrollTOTP(t, w, clk, pw, "")
	two := map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"one@elsewhere.test", "two@elsewhere.test"}, "password": pw}
	if status, _, codes := put(two); status != http.StatusUnprocessableEntity || codes["code"] != "second_factor_required" {
		t.Fatalf("add with 2FA on, no code: %d %+v", status, codes)
	}
	two["code"] = "000000"
	if status, _, codes := put(two); status != http.StatusUnprocessableEntity || codes["code"] != "code_not_accepted" {
		t.Fatalf("add with a wrong code: %d %+v", status, codes)
	}
	clk.step()
	two["code"] = clk.code(t, secret)
	if status, fields, _ := put(two); status != http.StatusOK {
		t.Fatalf("add with password and code: %d %+v", status, fields)
	}
	// Removing stays easy.
	if status, fields, _ := put(map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"two@elsewhere.test"}}); status != http.StatusOK {
		t.Fatalf("remove: %d %+v", status, fields)
	}
}
