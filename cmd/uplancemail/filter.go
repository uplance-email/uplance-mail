package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"

	"uplancemail/internal/store"
)

// `uplancemail filter add|list|rm`: mail filters of a user, saved through
// store.SaveFilter like the user's own POST /api/settings/filters (same
// validation; the filter is enabled and goes after the user's last one).
// Each value of -to, -from and -subject is one "contains" condition; with
// several conditions any may match, unless -all asks for all of them. A
// -move folder is created on the first match, as for filters made in the app.
// Audited with actor "cli".

const filterAddUsage = `<user-email> -name N (-to a@x,b@y | -from ... | -subject ...) [-all] [-move Folder] [-flag] [-mark-read] [-stop]`

func (c *cli) filterAdd(args []string) error {
	var name, to, from, subject, move string
	var all, flagged, markRead, stop bool
	if err := c.open("filter add", args, 1, filterAddUsage, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "the filter's name")
		fs.StringVar(&to, "to", "", "comma list: To/Cc contains each value")
		fs.StringVar(&from, "from", "", "comma list: From contains each value")
		fs.StringVar(&subject, "subject", "", "comma list: Subject contains each value")
		fs.BoolVar(&all, "all", false, "all conditions must match (default: any)")
		fs.StringVar(&move, "move", "", "file the message into this folder (created if missing)")
		fs.BoolVar(&flagged, "flag", false, "flag the message")
		fs.BoolVar(&markRead, "mark-read", false, "mark the message as read")
		fs.BoolVar(&stop, "stop", false, "do not evaluate later filters when this one matches")
	}); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, "\r\n") || len(name) > 200 {
		return errors.New("-name: required, one line of at most 200 characters")
	}
	var conds []store.FilterCondition
	for _, g := range []struct{ field, list string }{
		{store.FilterFieldTo, to}, {store.FilterFieldFrom, from}, {store.FilterFieldSubject, subject}} {
		if g.list == "" {
			continue
		}
		for _, v := range strings.Split(g.list, ",") {
			if v = strings.TrimSpace(v); v == "" {
				return fmt.Errorf("-%s: empty value in %q", g.field, g.list)
			}
			conds = append(conds, store.FilterCondition{Field: g.field, Op: store.FilterOpContains, Value: v})
		}
	}
	if len(conds) == 0 {
		return errors.New("a condition is required: -to, -from or -subject")
	}
	var acts []store.FilterAction
	if move != "" {
		acts = append(acts, store.FilterAction{Type: store.FilterActionMove, Value: move})
	}
	if flagged {
		acts = append(acts, store.FilterAction{Type: store.FilterActionFlag})
	}
	if markRead {
		acts = append(acts, store.FilterAction{Type: store.FilterActionMarkRead})
	}
	if len(acts) == 0 {
		return errors.New("an action is required: -move, -flag or -mark-read")
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	f := &store.Filter{UserID: u.ID, Name: name, Enabled: true, MatchAll: all, Conditions: conds, Actions: acts, Stop: stop}
	if err := c.st.SaveFilter(ctx, f); err != nil {
		return err
	}
	_ = c.st.Audit(ctx, store.AuditEntry{Actor: "cli", UserID: u.ID, Action: "settings.filter.create",
		Target: "filter:" + strconv.FormatInt(f.ID, 10), Detail: map[string]any{"name": name}})
	fmt.Fprintf(c.out, "Created filter %d %q for %s (position %d)\n", f.ID, name, u.Email, f.Position)
	return nil
}

func (c *cli) filterList(args []string) error {
	if err := c.open("filter list", args, 1, "<user-email>", nil); err != nil {
		return err
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	fl, err := c.st.ListFilters(ctx, u.ID)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "POS\tID\tNAME\tENABLED\tMATCH\tCONDITIONS\tACTIONS\tSTOP")
	for _, f := range fl {
		var cs, as []string
		for _, x := range f.Conditions {
			field := x.Field
			if x.Header != "" {
				field += ":" + x.Header
			}
			cs = append(cs, fmt.Sprintf("%s %s %q", field, x.Op, x.Value))
		}
		for _, a := range f.Actions {
			if a.Value != "" {
				as = append(as, a.Type+" "+a.Value)
			} else {
				as = append(as, a.Type)
			}
		}
		match := "any"
		if f.MatchAll {
			match = "all"
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\t%t\t%s\t%s\t%s\t%t\n", f.Position, f.ID, f.Name, f.Enabled, match,
			strings.Join(cs, "; "), strings.Join(as, "; "), f.Stop)
	}
	return tw.Flush()
}

func (c *cli) filterRm(args []string) error {
	if err := c.open("filter rm", args, 2, "<user-email> <id>", nil); err != nil {
		return err
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("invalid filter id %q", c.args[1])
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	if err := c.st.DeleteFilter(ctx, u.ID, id); err != nil {
		return fmt.Errorf("filter %d of %s: %w", id, u.Email, err)
	}
	_ = c.st.Audit(ctx, store.AuditEntry{Actor: "cli", UserID: u.ID, Action: "settings.filter.delete",
		Target: "filter:" + strconv.FormatInt(id, 10)})
	fmt.Fprintf(c.out, "Deleted filter %d of %s\n", id, u.Email)
	return nil
}
