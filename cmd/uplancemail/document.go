package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"
)

// `uplancemail document add|list`: the documents a team member signs before
// a role (docs/TEAM.md, "Signed commitments"), from the server, the way the
// owner adds them under Admin, Documents. A document is saved under the
// owner's name (the account that would have added it on the web); `add`
// with -slug of an existing document saves its next version, which withdraws
// the open requests for older versions. Audited (esign.document.create).

func (c *cli) documentAdd(args []string) error {
	var title, file, slug string
	var required bool
	if err := c.open("document add", args, 0, "-title T -file F.md [-required] [-slug S]", func(fs *flag.FlagSet) {
		fs.StringVar(&title, "title", "", "the document's title (one line, up to 200 characters)")
		fs.StringVar(&file, "file", "", "Markdown file with the text (up to 200 KB)")
		fs.StringVar(&slug, "slug", "", "save the next version of this document instead of a new one")
		fs.BoolVar(&required, "required", false, "required before a team role")
	}); err != nil {
		return err
	}
	if title == "" || file == "" {
		fmt.Fprintln(c.errOut, "usage: uplancemail document add -title T -file F.md [-required] [-slug S]")
		return errUsage
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if !utf8.Valid(b) {
		return fmt.Errorf("%s is not UTF-8 text", file)
	}
	const bom = "\xef\xbb\xbf"
	body := strings.ReplaceAll(strings.TrimPrefix(string(b), bom), "\r\n", "\n")
	ctx := context.Background()
	owner, err := c.st.Owner(ctx)
	if err != nil {
		return fmt.Errorf("no owner account to save the document under: %w", err)
	}
	d, err := c.st.SaveSignDocument(ctx, slug, title, body, required, owner.ID)
	if err != nil {
		return err
	}
	c.audit("esign.document.create", d.Slug, map[string]any{"version": d.Version, "title": d.Title, "sha256": d.SHA256, "required": d.Required, "withdrew": d.Withdrew})
	req := "not required"
	if d.Required {
		req = "required before a team role"
	}
	fmt.Fprintf(c.out, "%s v%d: %s (%s)\nSHA-256 %s\n", d.Slug, d.Version, d.Title, req, d.SHA256)
	if d.Withdrew > 0 {
		fmt.Fprintf(c.out, "Withdrew %d open request(s) for older versions.\n", d.Withdrew)
	}
	return nil
}

func (c *cli) documentList(args []string) error {
	if err := c.open("document list", args, 0, "", nil); err != nil {
		return err
	}
	list, err := c.st.SignDocuments(context.Background())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tVERSION\tREQUIRED\tCURRENT\tCREATED\tTITLE")
	for _, d := range list {
		fmt.Fprintf(tw, "%s\t%d\t%v\t%v\t%s\t%s\n", d.Slug, d.Version, d.Required, d.Current(), d.CreatedAt.UTC().Format(time.DateOnly), d.Title)
	}
	return tw.Flush()
}
