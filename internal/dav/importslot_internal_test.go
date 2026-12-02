package dav

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"uplancemail/internal/httpapi"
)

// With every import slot taken, an upload is refused with 503 busy, read to
// its end first (a large one would otherwise see a connection reset).
func TestImportSlotsRefuseAfterReading(t *testing.T) {
	var releases []func()
	for range cap(importSlots) {
		rel, err := takeImportSlot(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	body := strings.NewReader(strings.Repeat("x", 300<<10))
	_, err := takeImportSlot(httptest.NewRecorder(), httptest.NewRequest("POST", "/", body), 1<<20)
	var he *httpapi.Error
	if !errors.As(err, &he) || he.Status != http.StatusServiceUnavailable || he.Code != "busy" {
		t.Fatalf("full: %v", err)
	}
	if body.Len() != 0 {
		t.Fatalf("%d bytes of the refused upload left unread", body.Len())
	}
	for _, rel := range releases {
		rel()
	}
	rel, err := takeImportSlot(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), 1<<20)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	rel()
}
