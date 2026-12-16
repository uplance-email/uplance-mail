// Package wkd publishes our users' OpenPGP keys: the OpenPGP Web Key
// Directory (draft-koch-openpgp-webkey-service) for every verified local
// domain, and the Autocrypt header of outgoing mail (internal/outbound
// calls AutocryptHeader). Both are a user choice, on by default
// (docs/E2EE.md, stage D).
//
// Routes:
//
//	GET /.well-known/openpgpkey/<domain>/hu/<hash>?l=<local>   advanced method, Host: openpgpkey.<domain>
//	GET /.well-known/openpgpkey/<domain>/policy                empty policy file (advanced method)
//	GET /.well-known/openpgpkey/hu/<hash>?l=<local>            direct method, Host: <domain>
//	GET /.well-known/openpgpkey/policy                         direct method policy
//	GET /api/account/key-publishing                            {wkd, autocrypt, hasKey}
//	PUT /api/account/key-publishing                            {wkd?, autocrypt?}
//
// <hash> is z-base-32(SHA-1(lowercase local part)). A key is served only
// for an address row of the domain that delivers to an active user who has
// an active key with that address as a user ID and did not opt out; the
// key is reduced to that one user ID (MinimalKey). Every miss is the same
// 404, so the directory cannot tell "no such user" from "opted out".
//
// Settings: the user settings "wkd.publish" and "wkd.autocrypt" ("0" = off,
// absent = on).
//
// DNS and certificate: the advanced method needs a CNAME openpgpkey.<domain>
// → the mail host and that name on the HTTPS certificate. With tls-mode
// acme the module adds openpgpkey.<platform domain> to the certificate
// (tlsprov.ExtraNames) once that name points to this server (a CNAME to our
// host name, or an address of ours; loopback answers from /etc/hosts do not
// count); it checks at start and every 6 hours and logs each check.
package wkd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/tlsprov"
)

func init() {
	app.Register(app.Module{
		Name: "wkd",
		Init: func(a *app.App) error {
			s := newService(a)
			a.API.Public("GET /.well-known/openpgpkey/{rest...}", s.serve)
			a.API.User("GET /api/account/key-publishing", s.getPrefs)
			a.API.User("PUT /api/account/key-publishing", s.putPrefs)
			if n, ok := a.TLS.(tlsprov.ExtraNames); ok {
				// Pending: the names are only known after the first DNS check
				// (loop), and the first certificate order waits for it.
				s.certNames = n
				s.namesReady = n.AddPendingNames(s.certHosts)
			}
			services.Store(a, s)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			v, _ := services.Load(a)
			s, _ := v.(*service)
			if s == nil || s.certNames == nil {
				return nil
			}
			if a.Cfg.Offline() {
				s.namesReady() // no check will run: nothing to wait for
				return nil
			}
			a.Go("wkd-dns", func() error { s.loop(ctx); return nil })
			return nil
		},
	})
}

var services sync.Map // *app.App -> *service

// lookupIP is the DNS seam of the certificate-name check.
type lookupIP func(ctx context.Context, host string) ([]net.IPAddr, error)

// lookupCNAME is the CNAME seam of the certificate-name check: the canonical
// name of host (host itself when it has no CNAME).
type lookupCNAME func(ctx context.Context, host string) (string, error)

type service struct {
	a          *app.App
	st         *store.Store
	ownHosts   []string // our web host names (hostname, public URL host)
	certNames  tlsprov.ExtraNames
	namesReady func() // tells certNames the first check is done (whatever it found)
	lookup     lookupIP
	cname      lookupCNAME
	localAddrs func() []netip.Addr // addresses of this machine's interfaces

	mu       sync.Mutex
	pointing []string // openpgpkey.<platform domain> names whose DNS points here
}

func newService(a *app.App) *service {
	s := &service{a: a, st: a.Store, lookup: net.DefaultResolver.LookupIPAddr, cname: net.DefaultResolver.LookupCNAME,
		localAddrs: interfaceAddrs}
	s.ownHosts = []string{trimDot(a.Cfg.Hostname)}
	if u, err := url.Parse(a.Cfg.PublicURL); err == nil && u.Hostname() != "" && !slices.Contains(s.ownHosts, trimDot(u.Hostname())) {
		s.ownHosts = append(s.ownHosts, trimDot(u.Hostname()))
	}
	return s
}

// interfaceAddrs lists the addresses of this machine's network interfaces.
func interfaceAddrs() []netip.Addr {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func requestHost(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return trimDot(h)
}

// ---------------------------------------------------------------- directory

// serve answers both WKD methods. The path decides the method; the Host
// header must belong to it (advanced: openpgpkey.<domain>, or our own host
// for testing; direct: <domain>).
func (s *service) serve(w http.ResponseWriter, r *http.Request) error {
	host := requestHost(r)
	parts := strings.Split(r.PathValue("rest"), "/")
	var domain, hash string
	advanced := true
	switch {
	case len(parts) == 3 && parts[1] == "hu":
		domain, hash = trimDot(parts[0]), parts[2]
	case len(parts) == 2 && parts[1] == "policy" && parts[0] != "hu":
		domain = trimDot(parts[0])
	case len(parts) == 2 && parts[0] == "hu":
		domain, hash, advanced = host, parts[1], false
	case len(parts) == 1 && parts[0] == "policy":
		domain, advanced = host, false
	default:
		return httpapi.ErrNotFound
	}
	if advanced && host != "openpgpkey."+domain && !slices.Contains(s.ownHosts, host) {
		return httpapi.ErrNotFound
	}
	ctx := r.Context()
	d, err := s.st.DomainByName(ctx, domain)
	if errors.Is(err, store.ErrNotFound) || err == nil && !d.Verified() {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*") // public data; web clients fetch it cross-origin
	if hash == "" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusOK)
		return nil
	}
	key, err := s.lookupKey(ctx, d, hash, r.URL.Query().Get("l"))
	if err != nil {
		return err
	}
	if key == nil {
		return httpapi.ErrNotFound
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "public, max-age=300") // an opt-out takes effect soon
	_, err = w.Write(key)
	return err
}

// lookupKey finds the key for hash in domain d; nil when there is none to
// publish. local (the "l" parameter) is optional: without it the domain's
// addresses are searched for the hash.
func (s *service) lookupKey(ctx context.Context, d *store.Domain, hash, local string) ([]byte, error) {
	if len(hash) != 32 {
		return nil, nil
	}
	var addr *store.Address
	if local != "" {
		if Hash(local) != hash {
			return nil, nil
		}
		a, _, err := s.st.LookupAddress(ctx, strings.ToLower(local)+"@"+d.Name)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		// LookupAddress falls back to +tag bases and catch-alls; only the
		// exact address has a key.
		if !strings.EqualFold(a.LocalPart, local) {
			return nil, nil
		}
		addr = a
	} else {
		list, err := s.st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			if a.Enabled && a.LocalPart != store.CatchAllLocalPart && Hash(a.LocalPart) == hash {
				addr = a
				break
			}
		}
	}
	if addr == nil || !addr.Enabled || addr.UserID == 0 {
		return nil, nil
	}
	u, err := s.st.UserByID(ctx, addr.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if u.Status != store.UserActive {
		return nil, nil
	}
	p, err := LoadPrefs(ctx, s.st, u.ID)
	if err != nil {
		return nil, err
	}
	if !p.WKD {
		return nil, nil
	}
	key, err := publishedKey(ctx, s.st, u.ID, strings.ToLower(addr.Email()))
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, ErrNoUID) {
		return nil, nil
	}
	return key, err
}

// ---------------------------------------------------------------- settings API

type prefsDTO struct {
	Prefs
	HasKey bool `json:"hasKey"`
}

func (s *service) getPrefs(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	p, err := LoadPrefs(r.Context(), s.st, u.ID)
	if err != nil {
		return err
	}
	has, err := s.st.HasKey(r.Context(), u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, prefsDTO{Prefs: p, HasKey: has})
	return nil
}

func (s *service) putPrefs(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		WKD       *bool `json:"wkd"`
		Autocrypt *bool `json:"autocrypt"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	p, err := LoadPrefs(ctx, s.st, u.ID)
	if err != nil {
		return err
	}
	if in.WKD != nil {
		p.WKD = *in.WKD
	}
	if in.Autocrypt != nil {
		p.Autocrypt = *in.Autocrypt
	}
	if err := SavePrefs(ctx, s.st, u.ID, p); err != nil {
		return err
	}
	if err := s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "wkd.prefs", Target: u.Email,
		Detail: map[string]any{"wkd": p.WKD, "autocrypt": p.Autocrypt}}); err != nil {
		s.a.Log.Warn("wkd: audit", "err", err)
	}
	return s.getPrefs(w, r)
}

// ---------------------------------------------------------------- certificate names

// certHosts is the tlsprov.NameSource: the openpgpkey.<platform domain>
// names whose DNS pointed here at the last check.
func (s *service) certHosts(context.Context) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.pointing...)
}

func (s *service) loop(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		s.checkNames(cctx)
		cancel()
		s.namesReady()
		t.Reset(6 * time.Hour)
	}
}

// usable reports whether a is an address another host can reach us at.
// Our own host name often resolves to a loopback address locally (Alpine's
// setup writes "127.0.0.1 <hostname>" into /etc/hosts), which says nothing
// about where public DNS sends the openpgpkey names.
func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() &&
		!a.IsLinkLocalMulticast() && !a.IsMulticast()
}

func addrOf(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

// checkNames resolves openpgpkey.<domain> of every verified platform
// domain and keeps those that point here: a CNAME to one of our host names,
// or an address that our host name resolves to or that is on one of our
// interfaces. A new name asks the certificate manager to look again at once.
// Every check logs one line with what it found.
func (s *service) checkNames(ctx context.Context) {
	log := s.a.Log
	list, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		log.Warn("wkd: list domains", "err", err)
		return
	}
	var checked []string
	for _, d := range list {
		if d.Kind == store.DomainPlatform && d.Verified() {
			checked = append(checked, "openpgpkey."+d.Name)
		}
	}
	if len(checked) == 0 {
		log.Info("wkd: certificate name check: nothing to add", "reason", "no verified platform domains")
		return
	}

	ours := map[netip.Addr]bool{}
	var ownAddrs, ownSkipped []string
	for _, h := range s.ownHosts {
		addrs, err := s.lookup(ctx, h)
		if err != nil {
			log.Info("wkd: own host does not resolve", "host", h, "err", err)
			continue
		}
		for _, ia := range addrs {
			a := addrOf(ia.IP)
			if !usable(a) {
				ownSkipped = append(ownSkipped, h+"="+a.String())
				continue
			}
			if !ours[a] {
				ours[a] = true
				ownAddrs = append(ownAddrs, a.String())
			}
		}
	}
	for _, a := range s.localAddrs() {
		if a = a.Unmap(); usable(a) && !a.IsPrivate() && !ours[a] {
			ours[a] = true
			ownAddrs = append(ownAddrs, a.String())
		}
	}

	var names, results []string
	for _, name := range checked {
		if cn, err := s.cname(ctx, name); err == nil && trimDot(cn) != name && slices.Contains(s.ownHosts, trimDot(cn)) {
			names = append(names, name)
			results = append(results, name+": here (CNAME "+trimDot(cn)+")")
			continue
		}
		addrs, err := s.lookup(ctx, name)
		if err != nil {
			results = append(results, name+": unresolved ("+err.Error()+")")
			continue
		}
		var got []string
		here := false
		for _, ia := range addrs {
			a := addrOf(ia.IP)
			got = append(got, a.String())
			here = here || ours[a]
		}
		if here {
			names = append(names, name)
			results = append(results, name+": here ("+strings.Join(got, ",")+")")
		} else {
			results = append(results, name+": elsewhere ("+strings.Join(got, ",")+")")
		}
	}

	s.mu.Lock()
	if len(ours) == 0 {
		// Without our own addresses only CNAMEs can tell: keep the names of
		// the last check that cannot be judged now.
		for _, n := range s.pointing {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	var added []string
	for _, n := range names {
		if !slices.Contains(s.pointing, n) {
			added = append(added, n)
		}
	}
	s.pointing = names
	s.mu.Unlock()

	attrs := []any{"checked", checked, "pointHere", len(names), "ownAddrs", ownAddrs, "results", results}
	if len(ownSkipped) > 0 {
		attrs = append(attrs, "ownAddrsIgnored", ownSkipped)
	}
	switch {
	case len(added) > 0 && s.certNames != nil:
		log.Info("wkd: openpgpkey hosts point here; adding them to the certificate", append(attrs, "added", added)...)
		s.certNames.Refresh()
		return
	case len(added) > 0:
		attrs = append(attrs, "reason", "no certificate manager (tls-mode is not acme)")
	case len(names) > 0:
		attrs = append(attrs, "reason", "already handed to the certificate manager")
	case len(ours) == 0:
		attrs = append(attrs, "reason", "own host unresolved (or only loopback) and no CNAME to it")
	default:
		attrs = append(attrs, "reason", "no openpgpkey name points here")
	}
	log.Info("wkd: certificate name check: nothing to add", attrs...)
}
