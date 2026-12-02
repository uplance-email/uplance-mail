package httpapi

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The CSP's trusted-types list and the policies the web app creates must be
// the same names: a policy the CSP lacks is refused by the browser (its
// feature breaks), a name the app no longer creates is an unused grant.
func TestTrustedTypesPoliciesMatchWebApp(t *testing.T) {
	root := filepath.Join("..", "..", "web", "src")
	if _, err := os.Stat(root); err != nil {
		t.Skip("web sources not here")
	}
	created := regexp.MustCompile(`(?:htmlPolicy|scriptURLPolicy)\("([a-z0-9-]+)"`)
	var names []string
	var raw []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".ts") || strings.HasSuffix(p, ".tsx")) {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(b)
		for _, m := range created.FindAllStringSubmatch(src, -1) {
			names = append(names, m[1])
		}
		if strings.Contains(src, "defaultPolicy(") && !strings.HasSuffix(p, "tt.ts") {
			names = append(names, "default")
		}
		// Every other way to make a policy goes through lib/tt.ts.
		if strings.Contains(src, ".createPolicy(") && filepath.Base(p) != "tt.ts" {
			raw = append(raw, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 0 {
		t.Errorf("createPolicy outside lib/tt.ts: %v", raw)
	}
	names = append(names, "dompurify") // DOMPurify's own (inside crypto/sanitize.ts)
	slices.Sort(names)
	if dup := slices.Compact(slices.Clone(names)); len(dup) != len(names) {
		t.Errorf("a policy name is created twice (browsers refuse the second): %v", names)
	}
	want := slices.Clone(TrustedTypesPolicies)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("web app creates %v, CSP allows %v", names, want)
	}
}
