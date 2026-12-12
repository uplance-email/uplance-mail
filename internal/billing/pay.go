package billing

// The payment origin (UPLANCEMAIL_PAY_HOST, e.g. pay.uplance.email). Stripe's
// embedded Checkout runs Stripe.js in the page that shows it; the mail app's
// document holds unlocked keys and decrypted mail and keeps its strict CSP
// and Trusted Types, so Stripe.js never runs there. Instead the mail app
// hands the user a single-use link to a small page set on an origin of its
// own (no mail app code, no session, no keys), served by this server for
// that host only (httpapi.Server.HandleHost):
//
//	GET  /checkout?lang=de|en#t=<token>   payweb/checkout.html: mounts embedded Checkout
//	GET  /done?session_id=cs_…&lang=      payweb/done.html: the outcome, read through our server
//	POST /api/pay/session {token, lang}   consumes the token → {clientSecret, publishableKey, purpose, plan, interval}
//	GET  /api/pay/status?session_id=      {status, paymentStatus, purpose} of one of our sessions
//	GET  /pay.js, /pay.css, /logo.svg, /fonts/*.woff2 …   static files (payweb/)
//
// Anything else on that host is a plain 404. The mail app's session cookie
// is host-only, so the browser never sends it here, and the mail API refuses
// state-changing requests from this origin (http.CrossOriginProtection:
// pay.<domain> is the same site, not the same origin).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"html"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/tlsprov"
)

//go:embed payweb
var paywebFS embed.FS

// Purposes of a pay link and a Checkout Session.
const (
	PurposeCheckout      = "checkout"
	PurposePaymentMethod = "payment_method"
	PurposeSupport       = "support" // voluntary support, a one-time payment (support.go)
)

const payTokenTTL = 15 * time.Minute

// Rate limits on the payment origin, per client in memory.
var (
	paySessionLimit = auth.Limit{Max: 30, Window: 10 * time.Minute}
	payStatusLimit  = auth.Limit{Max: 60, Window: time.Minute}
	payLinkLimit    = auth.Limit{Max: 20, Window: time.Hour}
	// Support pay links: three a day per account (support.go).
	supportLinkLimit = auth.Limit{Max: 3, Window: 24 * time.Hour}
)

// payCSP is Stripe's list for Stripe.js and embedded Checkout (with Link and
// 3D Secure), https://docs.stripe.com/security/guide#content-security-policy,
// plus our own files. Stripe.js comes from js.stripe.com only, never from us.
const payCSP = "default-src 'none'; " +
	"script-src 'self' https://js.stripe.com https://*.js.stripe.com https://checkout.stripe.com; " +
	"frame-src https://js.stripe.com https://*.js.stripe.com https://hooks.stripe.com https://checkout.stripe.com https://link.com https://*.link.com; " +
	"connect-src 'self' https://api.stripe.com https://checkout.stripe.com https://link.com https://*.link.com; " +
	"img-src 'self' data: https://*.stripe.com https://*.link.com; " +
	"style-src 'self' 'unsafe-inline'; font-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"

// payAPICSP keeps the JSON answers and the 404 inert.
const payAPICSP = "default-src 'none'; frame-ancestors 'none'; sandbox"

var (
	hostnameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	staticRe    = regexp.MustCompile(`^/(fonts/)?[a-z0-9][a-z0-9._-]{0,80}\.(js|css|svg|png|ico|woff2)$`)
	sessionIDRe = regexp.MustCompile(`^cs_[A-Za-z0-9_]{4,250}$`)
)

// checkPay validates the payment origin and the publishable key.
func (c *config) checkPay(a *app.App) {
	switch pk := c.publishableKey; {
	case pk == "":
	case !strings.HasPrefix(pk, "pk_test_") && !strings.HasPrefix(pk, "pk_live_"):
		c.problems = append(c.problems, EnvPublishable+" is not a publishable key (pk_test_…/pk_live_…)")
	case c.mode != "" && !strings.HasPrefix(pk, "pk_"+c.mode+"_"):
		c.problems = append(c.problems, EnvPublishable+" and "+EnvAPIKey+" belong to different modes (test/live)")
	}
	if c.payHost == "" {
		return
	}
	host, port := c.payHost, ""
	if h, p, err := net.SplitHostPort(c.payHost); err == nil {
		host, port = h, p
	}
	host = strings.TrimSuffix(host, ".")
	if !hostnameRe.MatchString(host) || (port != "" && !isPort(port)) {
		c.problems = append(c.problems, EnvPayHost+" is not a host name (e.g. pay.uplance.email)")
		return
	}
	// Never claim the mail app's own host: it would disappear behind the
	// payment pages.
	for _, mail := range []string{hostOfURL(c.publicURL), strings.ToLower(a.Cfg.Hostname)} {
		if mail != "" && host == mail {
			c.problems = append(c.problems, EnvPayHost+" must be a host of its own, not the mail app's "+mail)
			return
		}
	}
	scheme := "https"
	if u, err := url.Parse(c.publicURL); err == nil && u.Scheme == "http" {
		scheme = "http" // development only (UPLANCEMAIL_PUBLIC_URL=http://127.0.0.1:8025)
	}
	c.payHostname, c.payOrigin = host, scheme+"://"+c.payHost
}

func isPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// registerPayHost claims the payment origin's host on the web server and,
// with native HTTPS and ACME, on the certificate.
func (s *service) registerPayHost() {
	if s.cfg.payHostname == "" {
		return
	}
	s.a.API.HandleHost(s.cfg.payHostname, http.HandlerFunc(s.payHost))
	// With native HTTPS our own certificate must cover the host; behind a
	// proxy the proxy holds its certificate.
	if n, ok := s.a.TLS.(tlsprov.ExtraNames); ok && s.a.ServesHTTPS() {
		name := s.cfg.payHostname
		n.AddNames(func(context.Context) []string { return []string{name} })
	}
}

// payHost serves the payment origin.
func (s *service) payHost(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Del("Onion-Location") // the mail app's onion service has no payment pages
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin")
	// Wallets and some payment methods open popups that must reach back.
	h.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
	if s.a.Cfg.CookieSecure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/") {
		h.Set("Content-Security-Policy", payAPICSP)
		h.Set("Cache-Control", "no-store")
		var err error
		switch {
		case p == "/api/pay/session" && r.Method == http.MethodPost:
			err = s.paySession(w, r)
		case p == "/api/pay/consent" && r.Method == http.MethodPost:
			err = s.payConsent(w, r)
		case p == "/api/pay/status" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			err = s.payStatus(w, r)
		default:
			err = httpapi.ErrNotFound
		}
		if err != nil {
			s.a.API.WriteError(w, r, err)
		}
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		payNotFound(w)
		return
	}
	switch {
	case p == "/checkout":
		s.payPage(w, r, "payweb/checkout.html")
	case p == "/done":
		s.payPage(w, r, "payweb/done.html")
	case staticRe.MatchString(p):
		b, err := fs.ReadFile(paywebFS, "payweb"+p)
		if err != nil {
			payNotFound(w)
			return
		}
		ct := mime.TypeByExtension(path.Ext(p))
		if path.Ext(p) == ".woff2" {
			ct = "font/woff2"
		}
		h.Set("Content-Type", ct)
		h.Set("Content-Security-Policy", payAPICSP)
		h.Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	default:
		payNotFound(w)
	}
}

func payNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", payAPICSP)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Not found\n"))
}

// payPage sends a page with the language and the way back filled in.
func (s *service) payPage(w http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(paywebFS, name)
	if err != nil {
		payNotFound(w)
		return
	}
	page := strings.NewReplacer("__BACK_URL__", html.EscapeString(s.cfg.publicURL+PlanPage),
		"__LANG__", langOf(r.URL.Query().Get("lang"))).Replace(string(b))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", payCSP)
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(page))
}

func langOf(v string) string {
	if v == "en" {
		return "en"
	}
	return "de"
}

// sameOrigin: requests to the payment API come from the payment pages only.
func (s *service) sameOrigin(r *http.Request) bool {
	if r.Header.Get("Origin") != s.cfg.payOrigin {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin"
}

var (
	errCrossOrigin  = httpapi.Forbidden("cross_origin", "Cross-origin request refused")
	errTokenInvalid = &httpapi.Error{Status: http.StatusGone, Code: "token_invalid",
		Message: "This payment link has expired or was used already. Start again in Uplance Mail."}
	errNoCustomer = httpapi.Conflict("no_customer", "There is no subscription yet.")
	errSubscribed = httpapi.Conflict("already_subscribed", "You already have a subscription. Change the plan in Uplance Mail under \"Plan & Abrechnung\".")
)

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// payToken is a consumed billing_pay_tokens row.
type payToken struct {
	UserID                        int64
	Purpose, Plan, Interval, LKey string
	Amount                        int64 // support: cents
}

// consumeToken uses a pay link once: unknown, used and expired tokens are
// all the same answer.
func (s *service) consumeToken(ctx context.Context, token string) (*payToken, error) {
	if len(token) < 20 || len(token) > 100 {
		return nil, errTokenInvalid
	}
	var t payToken
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		var expires, used int64
		err := tx.QueryRowContext(ctx, `SELECT user_id, purpose, plan, interval, lookup_key, amount, expires_at, used_at
			FROM billing_pay_tokens WHERE token_hash = ?`, hashToken(token)).Scan(&t.UserID, &t.Purpose, &t.Plan, &t.Interval, &t.LKey, &t.Amount, &expires, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return errTokenInvalid
		} else if err != nil {
			return err
		}
		now := s.now().UnixMilli()
		if used != 0 || expires <= now {
			return errTokenInvalid
		}
		_, err = tx.ExecContext(ctx, `UPDATE billing_pay_tokens SET used_at = ? WHERE token_hash = ? AND used_at = 0`, now, hashToken(token))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// userLang is the account's language for the payment pages.
func (s *service) userLang(ctx context.Context, uid int64, r *http.Request) string {
	if m, err := s.st.UserSettings(ctx, uid); err == nil {
		if l := m["web.language"]; l == "de" || l == "en" {
			return l
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "en") {
		return "en"
	}
	return "de"
}

// entitled reports whether the account has a subscription that keeps its
// plan, asking Stripe first when it is a customer (our copy may lag).
func (s *service) entitled(ctx context.Context, uid int64, cust *customerRow) (bool, error) {
	if cust != nil {
		s.syncMu.Lock()
		err := s.syncCustomer(ctx, cust.CustomerID)
		s.syncMu.Unlock()
		if err != nil {
			s.log.Warn("billing: sync before checkout", "err", stripeErr(err))
		}
	}
	subs, err := s.subscriptions(ctx, uid)
	if err != nil {
		return false, err
	}
	return len(subs) > 0 && entitles(subs[0].Status), nil
}

// payLink is POST /api/billing/pay-link in the mail app: a single-use link
// to the payment origin, bound to the account, the purpose and the price.
func (s *service) payLink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Purpose  string `json:"purpose"`
		Plan     string `json:"plan"`
		Interval string `json:"interval"`
		Amount   int64  `json:"amount"` // support: cents, whole euros
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Purpose == "" {
		in.Purpose = PurposeCheckout
	}
	switch in.Purpose {
	case PurposeCheckout:
		fields := map[string]string{}
		if _, _, ok := s.cfg.plan(in.Plan); !ok {
			fields["plan"] = "Unknown plan."
		}
		if in.Interval != IntervalMonth && in.Interval != IntervalYear {
			fields["interval"] = `Use "month" or "year".`
		}
		if len(fields) > 0 {
			return httpapi.Invalid(fields)
		}
		// No sale without the provider's details for the confirmation.
		if !s.operator(ctx).complete() {
			return httpapi.Conflict("billing_not_ready", "Paid plans cannot be booked right now.")
		}
	case PurposePaymentMethod:
		in.Plan, in.Interval = "", ""
	case PurposeSupport:
		in.Plan, in.Interval = "", ""
		if !validSupportAmount(in.Amount) {
			return httpapi.Invalid(map[string]string{"amount": "Choose a whole amount in euros from 3 to 500."})
		}
		// The payment page and the receipt name the operator.
		if !s.operator(ctx).complete() {
			return httpapi.Conflict("billing_not_ready", "Payments cannot be made right now.")
		}
	default:
		return httpapi.Invalid(map[string]string{"purpose": `Use "checkout", "payment_method" or "support".`})
	}
	if in.Purpose != PurposeSupport {
		in.Amount = 0
	}
	if _, ok := s.a.Auth.Take("billing:paylink:"+strconv.FormatInt(u.ID, 10), payLinkLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: payLinkLimit.Window}
	}
	undoSupport := func() {}
	if in.Purpose == PurposeSupport {
		// Its own, tight limit: a cheap one-off payment is what card testers
		// look for, and declines count against the whole Stripe account.
		undo, ok := s.a.Auth.Take("billing:support:"+strconv.FormatInt(u.ID, 10), supportLinkLimit)
		if !ok {
			return &auth.RateLimitedError{RetryAfter: supportLinkLimit.Window}
		}
		undoSupport = undo
	}
	cust, err := s.customerOfUser(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	lk := ""
	if in.Purpose == PurposeCheckout {
		if ok, err := s.entitled(ctx, u.ID, cust); err != nil {
			return err
		} else if ok {
			return errSubscribed
		}
		price, ok, err := s.cat.price(ctx, in.Plan, in.Interval)
		if err != nil {
			return errUnavailable
		}
		if !ok {
			return httpapi.Invalid(map[string]string{"interval": "This plan is not offered for this interval."})
		}
		lk = price.LookupKey
	} else if in.Purpose == PurposeSupport {
		// No subscription or customer needed: anyone signed in may support.
		if err := s.supportReady(ctx); err != nil {
			undoSupport() // our side failed: the attempt does not count
			return err
		}
	} else if cust == nil {
		return errNoCustomer
	}
	token := newToken()
	now := s.now()
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO billing_pay_tokens (token_hash, user_id, purpose, plan, interval, lookup_key, amount, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, hashToken(token), u.ID, in.Purpose, in.Plan, in.Interval, lk, in.Amount, now.UnixMilli(), now.Add(payTokenTTL).UnixMilli())
		return err
	}); err != nil {
		return err
	}
	// The token goes in the fragment: browsers never send it to a server
	// (no proxy or access log sees it) and never put it in a Referer.
	q := url.Values{"lang": {s.userLang(ctx, u.ID, r)}}
	frag := url.Values{"t": {token}}
	httpapi.JSON(w, http.StatusOK, map[string]string{"url": s.cfg.payOrigin + "/checkout?" + q.Encode() + "#" + frag.Encode()})
	return nil
}

// paySession is POST /api/pay/session on the payment origin. Nothing is
// sold over Tor, also not with a pay host Host header on the onion listener.
func (s *service) paySession(w http.ResponseWriter, r *http.Request) error {
	if !s.enabled() {
		return ErrNotConfigured
	}
	if httpapi.IsOnion(r) {
		return ErrOnion
	}
	if !s.sameOrigin(r) {
		return errCrossOrigin
	}
	if _, ok := s.a.Auth.Take("billing:pay:"+auth.ClientKey(s.a.API.ClientIP(r)), paySessionLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: paySessionLimit.Window}
	}
	ctx := r.Context()
	var in struct {
		Token string `json:"token"`
		Lang  string `json:"lang"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	tok, err := s.consumeToken(ctx, in.Token)
	if err != nil {
		return err
	}
	u, err := s.st.UserByID(ctx, tok.UserID)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Status != store.UserActive {
		return errTokenInvalid
	} else if err != nil {
		return err
	}
	cust, err := s.customerOfUser(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var price planPrice
	switch tok.Purpose {
	case PurposeCheckout:
		if ok, err := s.entitled(ctx, u.ID, cust); err != nil {
			return err
		} else if ok {
			return errSubscribed
		}
		var ok bool
		if price, ok, err = s.cat.price(ctx, tok.Plan, tok.Interval); err != nil {
			return errUnavailable
		} else if !ok {
			return httpapi.Conflict("not_offered", "This plan is not offered any more.")
		}
	case PurposePaymentMethod:
		if cust == nil {
			return errNoCustomer
		}
	case PurposeSupport:
		if !validSupportAmount(tok.Amount) {
			return errTokenInvalid
		}
		if err := s.supportReady(ctx); err != nil {
			return err
		}
	}
	lang := langOf(in.Lang)
	sess, ref, price, err := s.createSession(ctx, u, tok, price, cust, lang)
	if err != nil {
		return err
	}
	out := PaySessionDTO{ClientSecret: sess.ClientSecret, PublishableKey: s.cfg.publishableKey, Purpose: tok.Purpose,
		Plan: tok.Plan, Interval: tok.Interval, Account: maskAddress(u.Email), UIMode: string(stripe.CheckoutSessionUIModeEmbeddedPage)}
	if tok.Purpose == PurposeSupport {
		// No order summary, no withdrawal and no consent: a gift, not a
		// purchase. The page shows the amount and the notice (pay.js).
		// No checkout ref to the page: it only matters to the consent call
		// of a purchase, and a known ref could be put on someone else's
		// payment link.
		out.UIMode = string(stripe.CheckoutSessionUIModeElements)
		out.Support = &SupportDTO{Amount: tok.Amount, Currency: "eur"}
		out.Links = s.legalLinks(lang)
	}
	if tok.Purpose == PurposeCheckout {
		out.UIMode, out.Checkout = string(stripe.CheckoutSessionUIModeElements), ref
		out.Summary, err = s.orderSummary(ctx, tok.Plan, price, isFoundingKey(price.LookupKey))
		if err != nil {
			return err
		}
		out.Links = s.legalLinks(lang)
		out.Consent = &ConsentDTO{Version: ConsentVersion, DE: ConsentDE, EN: ConsentEN}
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// PaySessionDTO is POST /api/pay/session (payweb/pay.js).
type PaySessionDTO struct {
	ClientSecret   string `json:"clientSecret"`
	PublishableKey string `json:"publishableKey"`
	Purpose        string `json:"purpose"`
	Plan           string `json:"plan"`
	Interval       string `json:"interval"`
	Account        string `json:"account"` // masked: whose account the page is for
	UIMode         string `json:"uiMode"`  // elements (purchase) | embedded_page (payment method)
	// Checkout identifies the purchase for POST /api/pay/consent.
	Checkout string         `json:"checkout,omitempty"`
	Summary  *OrderSummary  `json:"summary,omitempty"`
	Links    *LegalLinksDTO `json:"links,omitempty"`
	Consent  *ConsentDTO    `json:"consent,omitempty"`
	Support  *SupportDTO    `json:"support,omitempty"` // voluntary support: the amount
}

// OrderSummary is what the page shows right above the purchase button
// (§ 312j Abs. 2 BGB): the plan, its main features and the price; the
// amount due today comes from Stripe.js (it includes promotion codes).
type OrderSummary struct {
	Plan         string    `json:"plan"`
	Interval     string    `json:"interval"`
	Amount       int64     `json:"amount"`
	Currency     string    `json:"currency"`
	MonthlyAfter *PriceDTO `json:"monthlyAfter"` // yearly: then monthly at this price, cancellable monthly
	// Founding: the founding price (founding.go), kept while the
	// subscription stays on Business.
	Founding     bool      `json:"founding"`
	BulkEligible bool      `json:"bulkEligible"`
	Limits       LimitsDTO `json:"limits"`
}

// LegalLinksDTO are the mail app's legal pages.
type LegalLinksDTO struct {
	Terms      string `json:"terms"`
	Withdrawal string `json:"withdrawal"`
	Privacy    string `json:"privacy"`
}

// ConsentDTO is the text of the consent checkbox.
type ConsentDTO struct {
	Version string `json:"version"`
	DE      string `json:"de"`
	EN      string `json:"en"`
}

func (s *service) orderSummary(ctx context.Context, plan string, price planPrice, founding bool) (*OrderSummary, error) {
	out := &OrderSummary{Plan: plan, Interval: price.Interval, Amount: price.Amount, Currency: price.Currency, BulkEligible: BulkPlans[plan],
		Founding: founding}
	if t, err := s.st.TierByName(ctx, plan); err == nil {
		if out.Limits, err = s.limitsOf(ctx, t); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if price.Interval == IntervalYear {
		m, ok, err := s.cat.price(ctx, plan, IntervalMonth)
		if founding {
			// A founding year continues at the founding monthly price.
			m, ok, err = s.cat.foundingPrice(ctx, IntervalMonth)
		}
		if err == nil && ok {
			out.MonthlyAfter = &PriceDTO{Interval: IntervalMonth, Amount: m.Amount, Currency: m.Currency}
		}
	}
	return out, nil
}

func (s *service) legalLinks(lang string) *LegalLinksDTO {
	if lang == "en" {
		return &LegalLinksDTO{Terms: s.cfg.publicURL + "/terms", Withdrawal: s.cfg.publicURL + "/withdrawal", Privacy: s.cfg.publicURL + "/privacy"}
	}
	return &LegalLinksDTO{Terms: s.cfg.publicURL + "/nutzungsbedingungen", Withdrawal: s.cfg.publicURL + "/widerruf",
		Privacy: s.cfg.publicURL + "/datenschutz"}
}

// createSession makes the embedded Checkout Session of a consumed pay link:
// a subscription purchase, a voluntary support payment (payment mode), or
// (setup mode) a new payment method.
//
// A Business purchase gets the founding price while places are left
// (founding.go): a slot is reserved for this checkout first, and the
// session then expires with the reservation. The price used is returned.
func (s *service) createSession(ctx context.Context, u *store.User, tok *payToken, price planPrice, cust *customerRow,
	lang string) (*stripe.CheckoutSession, string, planPrice, error) {
	ref := newToken()
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO billing_checkouts (token, user_id, plan, interval, purpose, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			ref, u.ID, tok.Plan, tok.Interval, tok.Purpose, s.now().UnixMilli())
		return err
	}); err != nil {
		return nil, "", price, err
	}
	var foundingUntil time.Time
	if tok.Purpose == PurposeCheckout && tok.Plan == FoundingPlan {
		if fp, ok, err := s.cat.foundingPrice(ctx, tok.Interval); err == nil && ok {
			until := s.now().Add(foundingCheckoutTTL)
			reserved, err := s.reserveFounding(ctx, u.ID, ref, tok.Interval, until)
			if err != nil {
				return nil, "", price, err
			}
			if reserved {
				price, foundingUntil = fp, until
			}
		}
	}
	// A purchase uses Checkout Elements (ui_mode "elements"): Stripe's
	// fields in OUR page, confirmed by OUR button "Zahlungspflichtig
	// abonnieren" (§ 312j Abs. 3 BGB; Stripe's own "Abonnieren" button of
	// the embedded page and of the embedded form does not meet it) with
	// the order summary and the consent checkbox right above it. A new
	// payment method keeps the embedded page (nothing is bought there).
	uiMode := stripe.CheckoutSessionUIModeElements
	if tok.Purpose == PurposePaymentMethod {
		uiMode = stripe.CheckoutSessionUIModeEmbeddedPage
	}
	params := &stripe.CheckoutSessionCreateParams{
		UIMode:    stripe.String(string(uiMode)),
		ReturnURL: stripe.String(s.cfg.payOrigin + "/done?session_id={CHECKOUT_SESSION_ID}&lang=" + lang),
		// The opaque token of our row, never the account's id.
		ClientReferenceID:     stripe.String(ref),
		IntegrationIdentifier: stripe.String(IntegrationIdentifier),
		Locale:                stripe.String(lang),
		// No payment_method_types (Stripe picks the methods from the
		// Dashboard settings) and no automatic_tax (§ 19 UStG: no VAT).
		// We are the seller, not Stripe: Managed Payments (Stripe as
		// merchant of record, with its own tax handling) is on by default
		// for newer accounts and then refuses our products (no tax code)
		// and setup mode, so every session turns it off.
		ManagedPayments: &stripe.CheckoutSessionCreateManagedPaymentsParams{Enabled: stripe.Bool(false)},
	}
	if cust != nil {
		params.Customer = stripe.String(cust.CustomerID)
	}
	if !foundingUntil.IsZero() {
		// The session lives exactly as long as its founding reservation.
		params.ExpiresAt = stripe.Int64(foundingUntil.Unix())
	}
	switch tok.Purpose {
	case PurposePaymentMethod:
		params.Mode = stripe.String(string(stripe.CheckoutSessionModeSetup))
		params.Currency = stripe.String("eur") // required in setup mode without payment_method_types
	case PurposeSupport:
		// A one-time payment of the chosen amount on the support product
		// (support.go): no subscription, no promotion codes, no address, no
		// consent. Never submit_type "donate": this is not a donation.
		params.Mode = stripe.String(string(stripe.CheckoutSessionModePayment))
		params.LineItems = []*stripe.CheckoutSessionCreateLineItemParams{{
			PriceData: &stripe.CheckoutSessionCreateLineItemPriceDataParams{Currency: stripe.String("eur"),
				UnitAmount: stripe.Int64(tok.Amount), Product: stripe.String(s.cfg.supportProduct)},
			Quantity: stripe.Int64(1),
		}}
		if cust == nil {
			params.CustomerCreation = stripe.String("if_required")
		}
		// Finds the payment again should our checkout row be gone (the
		// account deleted while the session was open).
		params.AddMetadata("purpose", PurposeSupport)
		// On the PaymentIntent too (Checkout does not copy session
		// metadata): Radar rules and the account's other integrations can
		// tell these charges apart.
		params.PaymentIntentData = &stripe.CheckoutSessionCreatePaymentIntentDataParams{
			Description: stripe.String("Uplance Mail – freiwillige Unterstützung"),
			Metadata:    map[string]string{"purpose": PurposeSupport},
		}
	default:
		params.Mode = stripe.String(string(stripe.CheckoutSessionModeSubscription))
		params.LineItems = []*stripe.CheckoutSessionCreateLineItemParams{{Price: stripe.String(price.ID), Quantity: stripe.Int64(1)}}
		if s.cfg.promoCodes {
			params.AllowPromotionCodes = stripe.Bool(true)
		}
		// The address goes on the invoice (above 250 € it must name the
		// recipient's address). A VAT id is entered under "Plan &
		// Abrechnung" → billing details (tax_id_collection belongs to
		// Stripe's own pages, not to Checkout Elements).
		params.BillingAddressCollection = stripe.String("required")
		// Flexible billing mode: Stripe's current proration and invoicing
		// model (plan changes, manage.go).
		params.SubscriptionData = &stripe.CheckoutSessionCreateSubscriptionDataParams{
			BillingMode: &stripe.CheckoutSessionCreateSubscriptionDataBillingModeParams{Type: stripe.String("flexible")},
		}
		if cust != nil {
			// What the customer enters is saved on the existing customer.
			params.CustomerUpdate = &stripe.CheckoutSessionCreateCustomerUpdateParams{Name: stripe.String("auto"), Address: stripe.String("auto")}
		}
		// No consent_collection: the terms are linked in our order summary
		// and the consent to start early is our own checkbox (consent.go).
	}
	params.SetIdempotencyKey("checkout-" + ref)
	sess, err := s.sc.V1CheckoutSessions.Create(ctx, params)
	if err != nil {
		s.log.Warn("billing: cannot create a checkout session", "err", stripeErr(err))
		if !foundingUntil.IsZero() {
			if err := s.releaseFounding(ctx, "checkout_token", ref, "no_session"); err != nil {
				s.log.Warn("billing: release founding slot", "err", err)
			}
		}
		return nil, "", price, errUnavailable
	}
	var older []string
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		older = older[:0]
		rows, err := tx.QueryContext(ctx, `SELECT session_id FROM billing_checkouts WHERE user_id = ? AND token <> ? AND session_id <> ''
			AND completed_at = 0 AND purpose = ? AND created_at >= ?`, u.ID, ref, tok.Purpose, s.now().Add(-24*time.Hour).UnixMilli())
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				older = append(older, id)
			}
		}
		rows.Close()
		if _, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET session_id = ? WHERE token = ?`, sess.ID, ref); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_founding_slots SET session_id = ?, updated_at = ? WHERE checkout_token = ? AND state = 'reserved'`,
			sess.ID, tx.Now(), ref); err != nil {
			return err
		}
		detail := map[string]any{"purpose": tok.Purpose, "plan": tok.Plan, "interval": tok.Interval}
		if !foundingUntil.IsZero() {
			detail["founding"] = true
		}
		if tok.Purpose == PurposeSupport {
			detail["amount"] = tok.Amount
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "billing.checkout", Target: u.Email, Detail: detail})
	}); err != nil {
		return nil, "", price, err
	}
	// One open checkout at a time, so two tabs cannot buy two subscriptions.
	for _, id := range older {
		_, err := s.sc.V1CheckoutSessions.Expire(ctx, id, nil)
		if err != nil && !isMissing(err) && !alreadyEnded(err) {
			s.log.Info("billing: cannot expire an older checkout session", "err", stripeErr(err))
			continue
		}
		if err == nil {
			// Expired now, so it can never complete: its founding place is
			// free again. (Already ended: it may have completed; the worker
			// asks Stripe once its reservation runs out.)
			if err := s.releaseFounding(ctx, "session_id", id, "replaced"); err != nil {
				s.log.Warn("billing: release founding slot", "err", err)
			}
		}
		// Expired (now or before) or completed: done, not tried again by the
		// next checkout. A completed one is handled by its webhook, which
		// finds the row by token.
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET session_id = '' WHERE session_id = ? AND completed_at = 0`, id)
			return err
		}); err != nil {
			s.log.Warn("billing: cannot mark a checkout session as ended", "err", err)
		}
	}
	return sess, ref, price, nil
}

// payStatus is GET /api/pay/status on the payment origin: the outcome of
// one of our sessions, read from Stripe (the URL proves nothing).
func (s *service) payStatus(w http.ResponseWriter, r *http.Request) error {
	if !s.enabled() {
		return ErrNotConfigured
	}
	if _, ok := s.a.Auth.Take("billing:paystatus:"+auth.ClientKey(s.a.API.ClientIP(r)), payStatusLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: payStatusLimit.Window}
	}
	ctx := r.Context()
	id := r.URL.Query().Get("session_id")
	if !sessionIDRe.MatchString(id) {
		return httpapi.ErrNotFound
	}
	var purpose string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT purpose FROM billing_checkouts WHERE session_id = ?`, id).Scan(&purpose)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	if body, ok := s.statuses.get(id); ok {
		httpapi.JSON(w, http.StatusOK, body)
		return nil
	}
	cs, err := s.sc.V1CheckoutSessions.Retrieve(ctx, id, nil)
	if isMissing(err) {
		return httpapi.ErrNotFound
	} else if err != nil {
		s.log.Warn("billing: cannot read a checkout session", "err", stripeErr(err))
		return errUnavailable
	}
	body := map[string]string{"status": string(cs.Status), "paymentStatus": string(cs.PaymentStatus), "purpose": purpose}
	s.statuses.put(id, body)
	httpapi.JSON(w, http.StatusOK, body)
	return nil
}

// statusCache keeps each session's /api/pay/status answer for a few
// seconds: however often the page (or anyone with the session id, which is
// in the /done address) asks, Stripe is read at most once per window and
// session, so the restricted key never runs into Stripe's rate limit.
type statusCache struct {
	mu sync.Mutex
	m  map[string]statusEntry
}

type statusEntry struct {
	at   time.Time
	body map[string]string
}

const (
	statusTTL     = 3 * time.Second
	statusEntries = 1000
)

func (c *statusCache) get(id string) (map[string]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || time.Since(e.at) > statusTTL {
		return nil, false
	}
	return e.body, true
}

func (c *statusCache) put(id string, body map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= statusEntries {
		c.m = map[string]statusEntry{} // small and short-lived: start over rather than evict
	}
	c.m[id] = statusEntry{at: time.Now(), body: body}
}

// maskAddress shows whose account a payment page belongs to without
// spelling the address out: "a…@example.com". A link someone else sent
// shows their account, so the page asks to check it (phishing).
func maskAddress(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" {
		return "…"
	}
	first := []rune(local)[0]
	return string(first) + "…@" + domain
}
