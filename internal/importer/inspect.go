package importer

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
)

// Inspect prints what the importer sees in a Poste.io data directory: the
// database schema, the column mapping, the accounts (hash schemes only, no
// hashes) and every account's Maildir folders. It only reads.
func Inspect(ctx context.Context, dir string, w io.Writer) error {
	fmt.Fprintf(w, "Source: %s\n", dir)
	listDir(w, dir, "  ")
	if d := filepath.Join(dir, "domains"); isDir(d) {
		fmt.Fprintf(w, "\n%s:\n", d)
		listDir(w, d, "  ")
	}

	src, err := OpenSource(ctx, dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "\nDatabase: %s\n", src.DBPath)
	for _, t := range src.Tables {
		var cols []string
		for _, c := range t.Columns {
			cols = append(cols, c.Name+" "+strings.ToLower(c.Type))
		}
		fmt.Fprintf(w, "  %s (%d rows): %s\n", t.Name, t.Rows, strings.Join(cols, ", "))
	}
	fmt.Fprintf(w, "\nAccount table %q, column mapping:\n", src.UserTbl)
	roles := make([]string, 0, len(userRoles))
	for r := range userRoles {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	for _, r := range roles {
		c := src.UserCols[r]
		if c == "" {
			c = "-"
		}
		fmt.Fprintf(w, "  %-13s %s\n", r, c)
	}

	fmt.Fprintln(w, "\nAccounts:")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  ADDRESS\tIMPORT AS\tHASH\tADMIN\tDISABLED\tQUOTA\tNAME\tREDIRECT TO\tHOME")
	for _, a := range src.Accounts {
		q := "-"
		if a.QuotaBytes > 0 {
			q = fmt.Sprintf("%d MB", a.QuotaBytes>>20)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%v\t%v\t%s\t%s\t%s\t%s\n", a.Address, accountKind(a), HashScheme(a.PasswordHash),
			a.SuperAdmin, a.Disabled, q, a.Name, strings.Join(a.RedirectTo, ","), a.Home)
	}
	tw.Flush()
	if len(src.Aliases) > 0 {
		fmt.Fprintln(w, "\nAliases (separate table):")
		for _, al := range src.Aliases {
			fmt.Fprintf(w, "  %s -> %s\n", al.Address, strings.Join(al.Targets, ", "))
		}
	}
	fmt.Fprintln(w, "\nDomains:")
	for _, d := range src.Domains {
		dk := "no DKIM key found (a new one would be generated)"
		if d.DKIMKey != "" {
			sel := d.DKIMSelector
			if sel == "" {
				sel = "UNKNOWN selector: key not usable"
			}
			dk = "DKIM key in " + d.DKIMFrom + ", selector " + sel
		}
		fmt.Fprintf(w, "  %s: %s\n", d.Name, dk)
	}
	for _, wn := range src.Warnings {
		fmt.Fprintf(w, "WARNING: %s\n", wn)
	}

	fmt.Fprintln(w, "\nMaildirs:")
	for _, a := range src.Accounts {
		if accountKind(a) == "forward-only" {
			continue
		}
		root, err := src.MaildirRoot(a)
		if err != nil {
			fmt.Fprintf(w, "  %s: %v\n", a.Address, err)
			continue
		}
		fmt.Fprintf(w, "  %s: %s\n", a.Address, root)
		for _, n := range []string{"dovecot-uidlist", "dovecot-keywords", "subscriptions", "maildirsize"} {
			if _, err := os.Stat(filepath.Join(root, n)); err == nil {
				fmt.Fprintf(w, "      has %s\n", n)
			}
		}
		folders, err := ListFolders(root)
		if err != nil {
			fmt.Fprintf(w, "      error: %v\n", err)
			continue
		}
		for _, f := range folders {
			msgs, err := ListMessages(f)
			if err != nil {
				fmt.Fprintf(w, "      %s: error: %v\n", f.Name, err)
				continue
			}
			var size int64
			var nNew int
			letters := map[rune]int{}
			for _, m := range msgs {
				size += m.Size
				if m.InNew {
					nNew++
				}
				_, info := splitInfo(filepath.Base(m.Path))
				for _, c := range info {
					letters[c]++
				}
			}
			var fl []string
			for c, n := range letters {
				fl = append(fl, fmt.Sprintf("%c=%d", c, n))
			}
			sort.Strings(fl)
			marker := ""
			if _, err := os.Stat(filepath.Join(f.Dir, "maildirfolder")); err == nil {
				marker = ", maildirfolder"
			}
			role, _ := SpecialUse(f.Name)
			if f.Raw == "" {
				role = "inbox"
			}
			if role != "" {
				role = " [" + role + "]"
			}
			fmt.Fprintf(w, "      %-28q -> %s%s: %d msgs (%d in new/), %d KB, flags {%s}, layout %s%s\n",
				f.Raw, f.Name, role, len(msgs), nNew, size>>10, strings.Join(fl, " "), f.Layout, marker)
		}
	}
	return nil
}

func listDir(w io.Writer, dir, indent string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintf(w, "%serror: %v\n", indent, err)
		return
	}
	for _, e := range ents {
		suffix := ""
		if e.IsDir() {
			suffix = "/"
		} else if fi, err := e.Info(); err == nil {
			suffix = fmt.Sprintf("  (%d bytes)", fi.Size())
		}
		fmt.Fprintf(w, "%s%s%s\n", indent, e.Name(), suffix)
	}
}
