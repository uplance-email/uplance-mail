package acme

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// files is the on-disk state of one CA directory (<data>/acme/<ca>).
type files struct{ dir string }

const (
	fileAccountKey = "account.key"
	fileAccount    = "account.json"
	fileCert       = "cert.pem"
	fileCertKey    = "cert.key"
	fileState      = "state.json"
)

func (f files) path(name string) string { return filepath.Join(f.dir, name) }

// state is the persisted retry state: it survives restarts so a crash loop
// cannot turn into a burst of failed orders.
type state struct {
	Failures    int       `json:"failures,omitempty"`
	LastFailure time.Time `json:"lastFailure,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
	NextAttempt time.Time `json:"nextAttempt,omitzero"`
	// ExtrasFailedAt is when an order including names from AddNames
	// sources failed; they are left out for extrasRetry after it.
	ExtrasFailedAt time.Time `json:"extrasFailedAt,omitzero"`
	// BadExtras are extra names the CA named as the reason an order failed
	// (name -> when): only they are left out for extrasRetry, so that one
	// customer's host cannot keep everyone else's off the certificate.
	BadExtras map[string]time.Time `json:"badExtras,omitempty"`
}

func (s state) empty() bool {
	return s.Failures == 0 && s.LastFailure.IsZero() && s.LastError == "" && s.NextAttempt.IsZero() &&
		s.ExtrasFailedAt.IsZero() && len(s.BadExtras) == 0
}

func (f files) loadState() state {
	var s state
	if b, err := os.ReadFile(f.path(fileState)); err == nil {
		_ = json.Unmarshal(b, &s) // a corrupt file just means "no backoff"
	}
	return s
}

func (f files) saveState(s state) {
	if s.empty() {
		_ = os.Remove(f.path(fileState))
		return
	}
	if b, err := json.MarshalIndent(s, "", "  "); err == nil {
		_ = writeFileAtomic(f.path(fileState), b)
	}
}

func (f files) loadCert() (*tls.Certificate, error) {
	certPEM, err := os.ReadFile(f.path(fileCert))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(f.path(fileCertKey))
	if err != nil {
		return nil, err
	}
	return parseCert(certPEM, keyPEM)
}

// saveCert writes key then certificate, each atomically. A crash between
// the two leaves a mismatched pair, which loadCert rejects (then the next
// start simply requests a new certificate).
func (f files) saveCert(certPEM, keyPEM []byte) error {
	if err := writeFileAtomic(f.path(fileCertKey), keyPEM); err != nil {
		return err
	}
	return writeFileAtomic(f.path(fileCert), certPEM)
}

// writeFileAtomic writes data to a temporary file in the same directory,
// syncs it and renames it over path. The file is private (os.CreateTemp
// creates it with mode 0600).
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("acme: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("acme: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("acme: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("acme: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("acme: %w", err)
	}
	return nil
}
