package domains

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Client ports: IMAPS, SMTPS (implicit TLS) and submission (STARTTLS).
const (
	portIMAPS       = 993
	portSubmissions = 465
	portSubmission  = 587
)

func (s *service) autoconfigRoutes() {
	api := s.a.API
	api.Public("GET /.well-known/autoconfig/mail/config-v1.1.xml", s.thunderbird)
	api.Public("GET /mail/config-v1.1.xml", s.thunderbird)
	for _, p := range []string{"/autodiscover/autodiscover.xml", "/Autodiscover/Autodiscover.xml"} {
		api.Public("POST "+p, s.autodiscover)
		api.Public("GET "+p, s.autodiscover)
	}
	api.Public("GET /.well-known/mta-sts.txt", s.mtaSTS)
}

func xmlText(v string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(v))
	return b.String()
}

func requestHost(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return trimDot(h)
}

// hostedDomain returns the verified local domain d (or nil).
func (s *service) hostedDomain(ctx context.Context, name string) *store.Domain {
	d, err := s.st.DomainByName(ctx, name)
	if err != nil || !d.Verified() {
		return nil
	}
	return d
}

// clientDomain picks the domain from ?emailaddress= or the Host
// (autoconfig.<domain>, or the domain itself).
func (s *service) clientDomain(r *http.Request) (*store.Domain, string) {
	email := strings.TrimSpace(r.URL.Query().Get("emailaddress"))
	if email != "" {
		if _, dom, err := store.SplitAddress(email); err == nil {
			return s.hostedDomain(r.Context(), dom), email
		}
		return nil, ""
	}
	host := requestHost(r)
	for _, p := range []string{"autoconfig.", "autodiscover."} {
		if d := s.hostedDomain(r.Context(), strings.TrimPrefix(host, p)); d != nil && strings.HasPrefix(host, p) {
			return d, ""
		}
	}
	return s.hostedDomain(r.Context(), host), ""
}

func (s *service) thunderbird(w http.ResponseWriter, r *http.Request) error {
	d, _ := s.clientDomain(r)
	if d == nil {
		return httpapi.ErrNotFound
	}
	host := xmlText(s.client)
	name := xmlText(d.Name)
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="%[1]s">
    <domain>%[1]s</domain>
    <displayName>%[1]s</displayName>
    <displayShortName>%[1]s</displayShortName>
    <incomingServer type="imap">
      <hostname>%[2]s</hostname>
      <port>%[3]d</port>
      <socketType>SSL</socketType>
      <username>%%EMAILADDRESS%%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>%[2]s</hostname>
      <port>%[4]d</port>
      <socketType>SSL</socketType>
      <username>%%EMAILADDRESS%%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>%[2]s</hostname>
      <port>%[5]d</port>
      <socketType>STARTTLS</socketType>
      <username>%%EMAILADDRESS%%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>
`, name, host, portIMAPS, portSubmissions, portSubmission)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = io.WriteString(w, body)
	return nil
}

// autodiscoverRequest is Outlook's POX request.
type autodiscoverRequest struct {
	Request struct {
		EMailAddress string `xml:"EMailAddress"`
	} `xml:"Request"`
}

func (s *service) autodiscover(w http.ResponseWriter, r *http.Request) error {
	email := strings.TrimSpace(r.URL.Query().Get("emailaddress"))
	if r.Method == http.MethodPost {
		var req autodiscoverRequest
		if err := xml.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			return httpapi.BadRequest("bad_xml", "Malformed autodiscover request")
		}
		email = strings.TrimSpace(req.Request.EMailAddress)
	}
	local, dom, err := store.SplitAddress(email)
	if err != nil || local == "" {
		return httpapi.ErrNotFound
	}
	if s.hostedDomain(r.Context(), dom) == nil {
		return httpapi.ErrNotFound
	}
	login := xmlText(local + "@" + dom)
	host := xmlText(s.client)
	proto := func(typ string, port int) string {
		return fmt.Sprintf(`      <Protocol>
        <Type>%s</Type>
        <Server>%s</Server>
        <Port>%d</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>%s</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <AuthRequired>on</AuthRequired>
      </Protocol>
`, typ, host, port, login)
	}
	body := `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
` + proto("IMAP", portIMAPS) + proto("SMTP", portSubmissions) + `    </Account>
  </Response>
</Autodiscover>
`
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = io.WriteString(w, body)
	return nil
}

// mobileconfig is an Apple configuration profile (IMAP + SMTP, CardDAV and
// CalDAV on the web host, port 443, found via /.well-known) for the
// signed-in user, without the password (the device asks for it).
func (s *service) mobileconfig(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	email := u.Email
	if q := strings.TrimSpace(r.URL.Query().Get("email")); q != "" {
		ok, err := s.st.CanSendAs(r.Context(), u.ID, q)
		if err != nil {
			return err
		}
		if !ok {
			return httpapi.ErrNotFound
		}
		email = strings.ToLower(q)
	}
	_, dom, err := store.SplitAddress(email)
	if err != nil {
		return httpapi.ErrNotFound
	}
	body, err := s.MobileConfig(email, u.DisplayName, dom)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="`+dom+`.mobileconfig"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
	return nil
}

func uuid() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := strings.ToUpper(hex.EncodeToString(b[:]))
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// MobileConfig renders the profile.
func (s *service) MobileConfig(email, name, domain string) ([]byte, error) {
	if email == "" {
		return nil, errors.New("domains: empty email")
	}
	u1, err := uuid()
	if err != nil {
		return nil, err
	}
	u2, err := uuid()
	if err != nil {
		return nil, err
	}
	u3, err := uuid()
	if err != nil {
		return nil, err
	}
	u4, err := uuid()
	if err != nil {
		return nil, err
	}
	rev := reverseDNS(s.client)
	if name == "" {
		name = email
	}
	e, n, h := xmlText(email), xmlText(name), xmlText(s.client)
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>EmailAccountDescription</key><string>%[1]s</string>
      <key>EmailAccountName</key><string>%[2]s</string>
      <key>EmailAccountType</key><string>EmailTypeIMAP</string>
      <key>EmailAddress</key><string>%[1]s</string>
      <key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
      <key>IncomingMailServerHostName</key><string>%[3]s</string>
      <key>IncomingMailServerPortNumber</key><integer>%[4]d</integer>
      <key>IncomingMailServerUseSSL</key><true/>
      <key>IncomingMailServerUsername</key><string>%[1]s</string>
      <key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
      <key>OutgoingMailServerHostName</key><string>%[3]s</string>
      <key>OutgoingMailServerPortNumber</key><integer>%[5]d</integer>
      <key>OutgoingMailServerUseSSL</key><true/>
      <key>OutgoingMailServerUsername</key><string>%[1]s</string>
      <key>OutgoingPasswordSameAsIncomingPassword</key><true/>
      <key>PayloadDescription</key><string>Email account %[1]s</string>
      <key>PayloadDisplayName</key><string>%[1]s</string>
      <key>PayloadIdentifier</key><string>%[6]s.email.%[7]s</string>
      <key>PayloadType</key><string>com.apple.mail.managed</string>
      <key>PayloadUUID</key><string>%[7]s</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
    <dict>
      <key>CardDAVAccountDescription</key><string>%[1]s contacts</string>
      <key>CardDAVHostName</key><string>%[10]s</string>
      <key>CardDAVPort</key><integer>443</integer>
      <key>CardDAVUseSSL</key><true/>
      <key>CardDAVUsername</key><string>%[1]s</string>
      <key>PayloadDescription</key><string>Contacts of %[1]s</string>
      <key>PayloadDisplayName</key><string>%[1]s contacts</string>
      <key>PayloadIdentifier</key><string>%[6]s.carddav.%[11]s</string>
      <key>PayloadType</key><string>com.apple.carddav.account</string>
      <key>PayloadUUID</key><string>%[11]s</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
    <dict>
      <key>CalDAVAccountDescription</key><string>%[1]s calendar</string>
      <key>CalDAVHostName</key><string>%[10]s</string>
      <key>CalDAVPort</key><integer>443</integer>
      <key>CalDAVUseSSL</key><true/>
      <key>CalDAVUsername</key><string>%[1]s</string>
      <key>PayloadDescription</key><string>Calendars of %[1]s</string>
      <key>PayloadDisplayName</key><string>%[1]s calendar</string>
      <key>PayloadIdentifier</key><string>%[6]s.caldav.%[12]s</string>
      <key>PayloadType</key><string>com.apple.caldav.account</string>
      <key>PayloadUUID</key><string>%[12]s</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Sets up mail, contacts and calendars for %[1]s.</string>
  <key>PayloadDisplayName</key><string>%[8]s mail</string>
  <key>PayloadIdentifier</key><string>%[6]s.profile.%[9]s</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>%[9]s</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`, e, n, h, portIMAPS, portSubmissions, xmlText(rev), u1, xmlText(domain), u2, xmlText(s.webHost), u3, u4)
	return []byte(body), nil
}

func reverseDNS(host string) string {
	parts := strings.Split(host, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, ".")
}
