package legal_test

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

type licenseDoc struct {
	Components []struct {
		Name, Version, License, URL, Text string
		UsedBy                            []string
	}
}

// requires reads go.mod's require entries: path -> version, and whether the
// entry is a direct one (no "// indirect"). Plain text parsing, no go list,
// so the test runs offline.
func requires(t *testing.T) (all map[string]string, direct []string) {
	t.Helper()
	b, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	all = map[string]string{}
	block := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "require (":
			block = true
			continue
		case block && line == ")":
			block = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimPrefix(line, "require ")
		case !block:
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		all[f[0]] = f[1]
		if !strings.Contains(line, "// indirect") {
			direct = append(direct, f[0])
		}
	}
	return all, direct
}

func TestLicensesServed(t *testing.T) {
	f := setup(t)
	var d licenseDoc
	if st := f.anon.Get("/api/legal/licenses", &d); st != http.StatusOK {
		t.Fatalf("status %d", st)
	}
	if len(d.Components) < 10 {
		t.Fatalf("only %d components", len(d.Components))
	}
	got := map[string]string{}
	std := false
	for _, c := range d.Components {
		if c.Name == "" || c.Version == "" || c.License == "" || c.URL == "" || len(c.UsedBy) == 0 || len(c.Text) < 100 {
			t.Errorf("incomplete entry %q: %+v", c.Name, c.License)
		}
		got[c.Name] = c.Version
		std = std || strings.HasPrefix(c.Name, "Go standard library")
	}
	if !std {
		t.Error("Go standard library missing")
	}
	// Every direct dependency is compiled in; a stale JSON after a go.mod
	// change fails here: go run ./internal/legal/genlicenses
	all, direct := requires(t)
	for _, p := range direct {
		if _, ok := got[p]; !ok {
			t.Errorf("%s (go.mod) missing from licenses_go.json", p)
		}
	}
	for p, v := range got {
		if want, ok := all[p]; ok && want != v {
			t.Errorf("%s: licenses_go.json has %s, go.mod %s", p, v, want)
		}
	}
}
