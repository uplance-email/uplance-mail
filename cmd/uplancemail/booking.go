package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/booking"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/outbound"
	"uplancemail/internal/store"
)

// `uplancemail booking page add|list`: booking pages (internal/booking) made
// by the operator for an account, e.g. the sales page of docs/BILLING.md,
// "Custom plans". A page is created through booking.Operator, the same
// checks and write as the owner's POST /api/booking/pages: slug rules and
// reserved words, slug holds, the plan's number of pages, the spam scan of
// title, description and location, the daily page changes and the account's
// encryption key. Free/busy stays off (it needs the owner's browser).
// Audited as booking.page.create with actor "cli".

const bookingAddUsage = `<owner-email> -slug S -title T [-description D] [-minutes 30] [-hours "mon-fri 10:00-12:00,14:00-17:00"] [-tz Europe/Berlin] [-buffer 10] [-notice-hours 24] [-horizon-days 30] [-daily 4] [-location L]`

func (c *cli) operator() *booking.Operator {
	log := app.NewLogger(c.cfg, c.errOut)
	return booking.NewOperator(c.cfg, c.st, outbound.NewTextScanner(c.st, c.cfg, log), log)
}

func (c *cli) bookingPageAdd(args []string) error {
	var slug, title, desc, hours, tz, location string
	var minutes, buffer, notice, horizon, daily int
	if err := c.open("booking page add", args, 1, bookingAddUsage, func(fs *flag.FlagSet) {
		fs.StringVar(&slug, "slug", "", "the page's address: <public URL>/book/<slug> (3 to 40 of a-z, 0-9 and inner hyphens)")
		fs.StringVar(&title, "title", "", "the page's title")
		fs.StringVar(&desc, "description", "", "text shown on the page")
		fs.IntVar(&minutes, "minutes", 30, "length of an appointment: 15, 30, 45, 60 or 90")
		fs.StringVar(&hours, "hours", "mon-fri 10:00-12:00,14:00-17:00", `weekly hours, e.g. "mon-fri 10:00-12:00,14:00-17:00; sat 10:00-13:00"`)
		fs.StringVar(&tz, "tz", "Europe/Berlin", "time zone of the hours (IANA name)")
		fs.IntVar(&buffer, "buffer", 10, "minutes kept free before and after each appointment (multiple of 5)")
		fs.IntVar(&notice, "notice-hours", 24, "earliest booking, hours from now")
		fs.IntVar(&horizon, "horizon-days", 30, "latest booking, days ahead")
		fs.IntVar(&daily, "daily", 4, "at most this many bookings a day (0 = no limit)")
		fs.StringVar(&location, "location", "", "where the appointment takes place (address, phone or video link)")
	}); err != nil {
		return err
	}
	if slug == "" || title == "" {
		fmt.Fprintf(c.errOut, "usage: uplancemail booking page add %s\n", bookingAddUsage)
		return errUsage
	}
	windows, err := parseHours(hours)
	if err != nil {
		return fmt.Errorf("-hours: %w", err)
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	p, err := c.operator().CreatePage(ctx, u, booking.PageInput{Slug: slug, Title: title, Description: desc,
		DurationMin: minutes, TimeZone: tz, Availability: windows, BufferBeforeMin: buffer, BufferAfterMin: buffer,
		MinNoticeHours: notice, HorizonDays: horizon, MaxPerDay: daily, Location: location})
	if err != nil {
		return pageError(err)
	}
	_ = c.st.Audit(ctx, store.AuditEntry{Actor: "cli", UserID: u.ID, Action: "booking.page.create",
		Target: "booking:" + strconv.FormatInt(p.ID, 10), Detail: map[string]any{"slug": p.Slug}})
	fmt.Fprintf(c.out, "Created booking page %s for %s:\n%s\n", p.Slug, u.Email, p.URL)
	return nil
}

// pageError spells out the refused fields of a validation error.
func pageError(err error) error {
	var he *httpapi.Error
	if !errors.As(err, &he) || len(he.Fields) == 0 {
		return err
	}
	var parts []string
	for f, why := range he.Fields {
		parts = append(parts, f+": "+why)
	}
	sort.Strings(parts)
	return fmt.Errorf("%s (%s)", he.Message, strings.Join(parts, ", "))
}

func (c *cli) bookingPageList(args []string) error {
	if err := c.parse("booking page list", args, nil); err != nil {
		return err
	}
	if len(c.args) > 1 {
		fmt.Fprintln(c.errOut, "usage: uplancemail booking page list [<owner-email>]")
		return errUsage
	}
	if err := c.openStore(); err != nil {
		return err
	}
	ctx := context.Background()
	var users []*store.User
	if len(c.args) == 1 {
		u, err := c.st.UserByEmail(ctx, c.args[0])
		if err != nil {
			return fmt.Errorf("user %s: %w", c.args[0], err)
		}
		users = []*store.User{u}
	} else {
		all, err := c.st.ListUsers(ctx)
		if err != nil {
			return err
		}
		users = all
	}
	op := c.operator()
	tw := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "OWNER\tSLUG\tMINUTES\tSTATE\tUPCOMING\tCREATED\tTITLE")
	for _, u := range users {
		pages, _, err := op.Pages(ctx, u)
		if err != nil {
			return err
		}
		for _, p := range pages {
			state := "on"
			switch {
			case p.OverLimit:
				state = "over-limit"
			case p.Paused:
				state = "paused"
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%d\t%s\t%s\n", u.Email, p.Slug, p.DurationMin, state, p.Upcoming,
				p.CreatedAt.Format(time.DateOnly), p.Title)
		}
	}
	return tw.Flush()
}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// parseHours reads weekly hours: groups separated by ";", each days (a
// comma list of days or ranges like mon-fri) and times (a comma list of
// HH:MM-HH:MM), e.g. "mon-fri 10:00-12:00,14:00-17:00; sat 10:00-13:00".
// The server checks the windows themselves (steps of 5 minutes, overlaps).
func parseHours(s string) ([]booking.Window, error) {
	var out []booking.Window
	for _, group := range strings.Split(s, ";") {
		f := strings.Fields(strings.ToLower(group))
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("%q: want days and times, like \"mon-fri 09:00-17:00\"", strings.TrimSpace(group))
		}
		var days []int
		for _, d := range strings.Split(f[0], ",") {
			from, to, rng := strings.Cut(d, "-")
			a, b := slices.Index(weekdays, from), slices.Index(weekdays, to)
			if !rng {
				b = a
			}
			if a < 0 || b < 0 {
				return nil, fmt.Errorf("%q: days are mon, tue, wed, thu, fri, sat, sun", d)
			}
			for i := a; ; i = (i + 1) % 7 {
				days = append(days, i)
				if i == b {
					break
				}
			}
		}
		for _, span := range strings.Split(f[1], ",") {
			from, to, ok := strings.Cut(span, "-")
			start, err1 := clockMinutes(from)
			end, err2 := clockMinutes(to)
			if !ok || err1 != nil || err2 != nil {
				return nil, fmt.Errorf("%q: times are HH:MM-HH:MM", span)
			}
			for _, d := range days {
				out = append(out, booking.Window{Day: d, Start: start, End: end})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no hours given")
	}
	return out, nil
}

// clockMinutes is "HH:MM" (00:00 to 24:00) in minutes after midnight.
func clockMinutes(s string) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil || len(m) != 2 || hh < 0 || mm < 0 || mm > 59 || hh*60+mm > 1440 {
		return 0, fmt.Errorf("bad time %q", s)
	}
	return hh*60 + mm, nil
}
