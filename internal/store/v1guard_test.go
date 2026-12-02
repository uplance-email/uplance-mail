package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// New accounts are on sign-in v2 (docs/E2EE.md, "Account creation"). The
// only server code that makes or sets a sign-in v1 credential is listed
// here: the Poste.io hash import and the CLI's -password-hash (AllowV1),
// and the exempt accounts' password (SetExemptPassword, the DMARC report
// mailboxes through keyring.Service.ResetByOther). A new caller is a
// decision for docs/E2EE.md first, then this list.
func TestV1CredentialCallers(t *testing.T) {
	allowed := map[string][]string{
		`AllowV1`:                  {"cmd/uplancemail/main.go", "internal/importer/importer.go", "internal/store/accounts.go", "internal/apptest/apptest.go"},
		`SetExemptPassword`:        {"internal/keyring/v2.go", "internal/store/accounts.go"},
		`SetExemptInitialPassword`: {"internal/keyring/v2.go", "internal/store/accounts.go"},
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`\b(AllowV1|SetExemptPassword|SetExemptInitialPassword)\b`)
	seen := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n == "web" || n == "desktop" || strings.HasPrefix(n, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		for _, m := range re.FindAllString(string(src), -1) {
			seen++
			if !slices.Contains(allowed[m], rel) {
				t.Errorf("%s uses %s: new accounts must be on sign-in v2 (docs/E2EE.md, \"Account creation\")", rel, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 4 {
		t.Fatalf("only %d uses found: the walk missed the source tree", seen)
	}
}
