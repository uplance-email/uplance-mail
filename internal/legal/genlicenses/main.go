// Command genlicenses writes internal/legal/licenses_go.json: every Go module
// compiled into the server binary (cmd/uplancemail) and into the browser's
// davcore.wasm (cmd/davcore-wasm), the Go standard library and the vendored
// go-imap copy, each with its licence files from the module cache. The legal
// module embeds the file and serves it at GET /api/legal/licenses (the
// /licenses page). Run it from the repository root after changing go.mod:
//
//	go run ./internal/legal/genlicenses
//
// It needs the modules downloaded (go mod download) but no network itself.
// The output has no timestamp, so an unchanged dependency set gives an
// unchanged file.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// Component is one entry of the JSON (the same shape as web's licenses/web.json).
type Component struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License string   `json:"license"`
	URL     string   `json:"url"`
	UsedBy  []string `json:"usedBy"` // "server", "browser"
	Text    string   `json:"text"`
}

// File is the whole JSON document.
type File struct {
	Components []Component `json:"components"`
}

// targets lists what we ship: the server for the platforms we release for
// (dependencies differ per GOOS, e.g. golang.org/x/sys) and the browser wasm.
var targets = []struct {
	usedBy, goos, goarch, pkg string
}{
	{"server", "linux", "amd64", "./cmd/uplancemail"},
	{"server", "linux", "arm64", "./cmd/uplancemail"},
	{"server", "windows", "amd64", "./cmd/uplancemail"},
	{"browser", "js", "wasm", "./cmd/davcore-wasm"},
}

const out = "internal/legal/licenses_go.json"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "genlicenses:", err)
		os.Exit(1)
	}
}

type mod struct {
	path, version, dir string
	usedBy             map[string]bool
}

func run() error {
	// Work from the module root so `go generate` in internal/legal works too.
	gomod, err := goEnv("GOMOD")
	if err != nil {
		return err
	}
	if err := os.Chdir(filepath.Dir(gomod)); err != nil {
		return err
	}
	mods := map[string]*mod{}
	for _, t := range targets {
		cmd := exec.Command("go", "list", "-deps",
			"-f", "{{with .Module}}{{if not .Main}}{{with .Replace}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{else}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}{{end}}",
			t.pkg)
		cmd.Env = append(os.Environ(), "GOOS="+t.goos, "GOARCH="+t.goarch, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("go list %s (%s/%s): %w", t.pkg, t.goos, t.goarch, err)
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\t")
			if len(f) != 3 || f[0] == "" {
				continue
			}
			m := mods[f[0]]
			if m == nil {
				m = &mod{path: f[0], version: f[1], dir: f[2], usedBy: map[string]bool{}}
				mods[f[0]] = m
			}
			m.usedBy[t.usedBy] = true
		}
	}

	var doc File
	paths := make([]string, 0, len(mods))
	for p := range mods {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		m := mods[p]
		dir := m.dir
		if dir == "" {
			// Not listed (e.g. -mod=vendor elsewhere): fall back to the cache layout.
			d, err := cacheDir(m.path, m.version)
			if err != nil {
				return err
			}
			dir = d
		}
		text, err := licenceText(dir)
		if err != nil {
			return fmt.Errorf("%s@%s: %w", m.path, m.version, err)
		}
		doc.Components = append(doc.Components, Component{
			Name: m.path, Version: m.version, License: classify(text),
			URL: "https://pkg.go.dev/" + m.path + "@" + m.version, UsedBy: keys(m.usedBy), Text: text,
		})
	}

	// The standard library and runtime are in every Go binary, and Go's
	// wasm_exec.js runs the browser wasm.
	goroot, err := goEnv("GOROOT")
	if err != nil {
		return err
	}
	gover, err := goEnv("GOVERSION")
	if err != nil {
		return err
	}
	std, err := licenceText(goroot)
	if err != nil {
		return fmt.Errorf("GOROOT: %w", err)
	}
	doc.Components = append([]Component{{
		Name: "Go standard library and runtime", Version: strings.TrimPrefix(gover, "go"), License: classify(std),
		URL: "https://go.dev/", UsedBy: []string{"browser", "server"}, Text: std,
	}}, doc.Components...)

	// The patched go-imap server half lives in our module (internal/third_party),
	// so go list does not report it as a module of its own.
	vend, err := licenceText(filepath.Join("internal", "third_party", "goimap"))
	if err != nil {
		return fmt.Errorf("vendored go-imap: %w", err)
	}
	doc.Components = append(doc.Components, Component{
		Name: "go-imap imapserver (patched copy in internal/third_party/goimap)", Version: "v2.0.0-beta.9", License: classify(vend),
		URL: "https://github.com/emersion/go-imap", UsedBy: []string{"server"}, Text: vend,
	})

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}
	fmt.Printf("genlicenses: %d components -> %s\n", len(doc.Components), out)
	return nil
}

func goEnv(name string) (string, error) {
	b, err := exec.Command("go", "env", name).Output()
	if err != nil {
		return "", fmt.Errorf("go env %s: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// cacheDir is the module's directory in GOMODCACHE (capital letters are
// escaped as "!" + lower case there).
func cacheDir(path, version string) (string, error) {
	cache, err := goEnv("GOMODCACHE")
	if err != nil {
		return "", err
	}
	return filepath.Join(cache, filepath.FromSlash(escape(path))+"@"+escape(version)), nil
}

// escape is golang.org/x/mod/module.EscapePath's case folding, kept here so
// the generator adds no direct dependency to go.mod.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// licenceText joins the licence and notice files at the top of dir.
func licenceText(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := strings.ToUpper(e.Name())
		for _, p := range []string{"LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "PATENTS", "COPYRIGHT"} {
			if strings.HasPrefix(n, p) {
				names = append(names, e.Name())
				break
			}
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no licence file in %s", dir)
	}
	sort.Strings(names)
	var b strings.Builder
	for i, n := range names {
		t, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return "", err
		}
		if len(names) > 1 {
			if i > 0 {
				b.WriteString("\n\n")
			}
			fmt.Fprintf(&b, "==> %s <==\n\n", n)
		}
		b.WriteString(strings.TrimSpace(strings.ReplaceAll(string(t), "\r\n", "\n")))
	}
	return b.String(), nil
}

// classify names the licence from its text. Go modules have no licence
// field; the text is shown in full anyway, the id is only a label.
func classify(text string) string {
	t := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	var ids []string
	add := func(id string) {
		for _, x := range ids {
			if x == id {
				return
			}
		}
		ids = append(ids, id)
	}
	if strings.Contains(t, "apache license") && strings.Contains(t, "version 2.0") {
		add("Apache-2.0")
	}
	if strings.Contains(t, "mozilla public license") {
		add("MPL-2.0")
	}
	if strings.Contains(t, "permission is hereby granted, free of charge") {
		add("MIT")
	}
	if strings.Contains(t, "redistribution and use in source and binary forms") {
		if strings.Contains(t, "neither the name") || strings.Contains(t, "names of its contributors") {
			add("BSD-3-Clause")
		} else {
			add("BSD-2-Clause")
		}
	}
	if strings.Contains(t, "permission to use, copy, modify, and/or distribute") || strings.Contains(t, "permission to use, copy, modify, and distribute this software for any purpose") {
		add("ISC")
	}
	if strings.Contains(t, "this is free and unencumbered software") {
		add("Unlicense")
	}
	if len(ids) == 0 {
		return "see text"
	}
	return strings.Join(ids, " AND ")
}

func keys(m map[string]bool) []string {
	r := make([]string, 0, len(m))
	for k := range m {
		r = append(r, k)
	}
	sort.Strings(r)
	return r
}
