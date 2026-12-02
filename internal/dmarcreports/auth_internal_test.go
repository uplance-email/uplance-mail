package dmarcreports

import "testing"

func TestReportAuth(t *testing.T) {
	const pass = "mail.test;\r\n spf=pass smtp.mailfrom=bounce.google.com;\r\n dkim=pass header.d=google.com header.s=x;\r\n dmarc=pass (p=reject dis=none) header.from=mail.google.com"
	cases := []struct {
		name   string
		fields []string
		want   mailAuth
	}{
		{"none", nil, mailAuth{}},
		{"other authserv only", []string{"mx.google.com; dmarc=pass header.from=google.com"}, mailAuth{}},
		{"ours passes", []string{pass}, mailAuth{checked: true, sender: "google.com"}},
		{"ours fails", []string{"mail.test; spf=fail smtp.mailfrom=google.com; dkim=none; dmarc=fail header.from=google.com"},
			mailAuth{checked: true}},
		// A local delivery's "none" on top hides a forged pass below it.
		{"forged below ours", []string{"mail.test; none", pass}, mailAuth{checked: true}},
		{"ours below another", []string{"mx.other.test; dmarc=fail", pass}, mailAuth{checked: true, sender: "google.com"}},
		{"unparseable ours", []string{"mail.test; dmarc=pass header.from=(("}, mailAuth{checked: true}},
	}
	for _, c := range cases {
		if got := reportAuth(c.fields, "Mail.Test."); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if id := scopedReportID("google.com", "1:2"); id != "google.com:1:2" || shownReportID("google.com", id) != "1:2" {
		t.Errorf("scoped id %q", id)
	}
	if shownReportID("", "google.com:1") != "google.com:1" || scopedReportID("", "x") != "x" {
		t.Error("unscoped ids changed")
	}
}
