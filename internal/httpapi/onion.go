package httpapi

import (
	"context"
	"net"
	"net/http"
	"strings"
)

// The Tor onion service (internal/app/onion.go) serves the same handler as
// the HTTPS listener. Some answers differ there: the operator's identity
// (the legal pages' operator data) is never served over Tor and nothing can
// be bought there; the legal pages live on the clearnet site instead.

type onionKey struct{}

// WithOnion marks a connection's context as coming through the onion
// listener (http.Server.ConnContext of that listener).
func WithOnion(ctx context.Context) context.Context {
	return context.WithValue(ctx, onionKey{}, true)
}

// IsOnion reports whether the request came through the onion service: it
// arrived on the onion listener, or it names a .onion host. The Host header
// is the client's word, but asking for less (no operator data, no purchase)
// is all a clearnet client could get by faking it, so either signal counts.
func IsOnion(r *http.Request) bool {
	if on, _ := r.Context().Value(onionKey{}).(bool); on {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".onion")
}
