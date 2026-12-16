package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"uplancemail/internal/auth"
	"uplancemail/internal/billing"
	"uplancemail/internal/dav"
	"uplancemail/internal/domains/mailsec"
)

// `uplancemail setting list|get|set`: instance settings root may change on
// the server without signing in to the web app (the way the operator's
// tooling changes them, e.g. role ids and the staff two-factor rule). Only
// the keys below, each checked like its admin page checks it; every set is
// audited (setting.set). The running server reads these per use, so a
// change takes effect without a restart.

type settingRule struct {
	help  string
	check func(c *cli, ctx context.Context, value string) error
	// get and set, for a key that is a field of a JSON setting (else the
	// plain settings row of that name).
	get func(c *cli, ctx context.Context) (string, bool, error)
	set func(c *cli, ctx context.Context, value string) error
	// after prints what follows from the change (e.g. a DNS record to update).
	after func(c *cli, ctx context.Context)
}

// mtaStsKey is a field of mailsec.SettingKey (JSON), as the transport
// security page changes it.
const mtaStsKey = "domains.mta_sts_mode"

func mtaStsGet(c *cli, ctx context.Context) (string, bool, error) {
	set := mailsec.Load(ctx, c.st)
	return set.MTASTSMode, set.MTASTSMode != "", nil
}

func mtaStsSet(c *cli, ctx context.Context, v string) error {
	set := mailsec.Load(ctx, c.st)
	set.MTASTSMode = v
	b, err := json.Marshal(set)
	if err != nil {
		return err
	}
	return c.st.SetSetting(ctx, mailsec.SettingKey, string(b))
}

// mtaStsAfter: the _mta-sts TXT id is a digest of the policy, so it changes
// with the mode; senders fetch the policy again only when the id changes.
func mtaStsAfter(c *cli, ctx context.Context) {
	p := mailsec.PolicyFor(ctx, c.st, c.cfg)
	fmt.Fprintf(c.out, "Policy now:\n%s\nPublish for every domain: _mta-sts.<domain> TXT %q\n", p.Text, p.TXT())
}

// davSealAfter says what "dav.seal" now means (docs/E2EE.md, stage D
// "Phases"): what is sealed, what the running server's job still has to
// do, and whom it affects. Counts only.
func davSealAfter(c *cli, ctx context.Context) {
	v, _, _ := c.st.GetSetting(ctx, dav.SettingSeal)
	if strings.TrimSpace(v) != "1" {
		fmt.Fprint(c.out, `Sealing of contacts and calendars is off: new entries are stored readable again and the
background job stops. What is already sealed stays sealed (it never goes back to plaintext), and
accounts with sealed entries keep using the sealed path of the web app.
`)
		return
	}
	left, err := dav.SealBacklog(ctx, c.st)
	if err != nil {
		fmt.Fprintf(c.errOut, "cannot count what is left to seal: %v\n", err)
		return
	}
	apps, appUsers, err := dav.AppPasswordsWithoutKey(ctx, c.st)
	if err != nil {
		fmt.Fprintf(c.errOut, "cannot count app passwords: %v\n", err)
		return
	}
	limit := dav.MaxUserBytes(c.cfg.Getenv)
	proj, err := dav.ProjectSealing(ctx, c.st, limit)
	if err != nil {
		fmt.Fprintf(c.errOut, "cannot project the storage: %v\n", err)
		return
	}
	fmt.Fprintf(c.out, `Contacts and calendars of every user with a key are sealed from now on:
- New writes (CardDAV/CalDAV, web app, imports) are sealed at once.
- The running server's background job seals what is stored (within a minute; no restart needed):
  %s and %s of %s still plaintext. Between passes it checkpoints the WAL;
  once nothing is left to seal it rebuilds the database once (VACUUM, temporary files on the data
  volume, needs free space of about twice the database). Only after that VACUUM is no piece of the
  plaintext left in the database file.
- Sealed entries get new ETags: CardDAV/CalDAV apps download each entry once more (same content).
- Storage grows (OpenPGP packets, sealed card summaries): the objects still to seal take %s now
  and about %s sealed (+%s, %s). Against the limit of %s per user
  (UPLANCEMAIL_DAV_MAX_USER_BYTES), %s would end up over it and %d over 1.5 times it (the
  admins get an alert for those). Sealing goes on regardless; over the limit, new entries fail.
- App passwords made before the account had a key are refused for CardDAV/CalDAV, as for IMAP:
  %s of %s; they need a new app password.
- Users without a key are not affected.
`, plural(left.Objects, "object", "objects"), plural(left.Collections, "address book/calendar name", "address book/calendar names"),
		plural(left.Users, "user is", "users are"), humanBytes(proj.PlainBytes), humanBytes(proj.SealedBytes),
		humanBytes(proj.SealedBytes-proj.PlainBytes), plural(proj.Users, "user", "users"), humanBytes(limit),
		plural(proj.OverLimit, "user", "users"), proj.OverAlert, plural(apps, "app password", "app passwords"), plural(appUsers, "user", "users"))
}

// plural writes n with the singular or plural form of a noun.
func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// humanBytes writes n as B, KiB, MiB, GiB or TiB.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	v, suffix := float64(n), []string{"KiB", "MiB", "GiB", "TiB"}
	i := -1
	for v >= unit && i < len(suffix)-1 {
		v /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", v, suffix[i])
}

// readSetting reads a key as list and get show it.
func readSetting(c *cli, ctx context.Context, key string) (string, bool, error) {
	if r := settingRules[key]; r.get != nil {
		return r.get(c, ctx)
	}
	return c.st.GetSetting(ctx, key)
}

var snowflake = regexp.MustCompile(`^[0-9]{17,20}$`)

// discordRoleKeys must differ from each other (one Discord role, one purpose).
var discordRoleKeys = []string{"discord.role_verified", "discord.role_early_adopter", "discord.role_team", "discord.role_moderator", "discord.role_support"}

func discordRole(c *cli, ctx context.Context, key, value string) error {
	if value == "" {
		return nil
	}
	if !snowflake.MatchString(value) {
		return errors.New("a Discord role id is 17 to 20 digits (or empty for none)")
	}
	for _, other := range discordRoleKeys {
		if other == key {
			continue
		}
		if v, _, _ := c.st.GetSetting(ctx, other); strings.TrimSpace(v) == value {
			return fmt.Errorf("%s already uses this role", other)
		}
	}
	return nil
}

func oneOf(values ...string) func(*cli, context.Context, string) error {
	return func(_ *cli, _ context.Context, v string) error {
		for _, ok := range values {
			if v == ok {
				return nil
			}
		}
		return fmt.Errorf("one of: %s", strings.Join(values, ", "))
	}
}

var settingRules = func() map[string]settingRule {
	m := map[string]settingRule{
		"discord.enabled": {help: "1 = users may link their Discord account", check: oneOf("0", "1")},
		dav.SettingSeal: {help: "1 = seal contacts and calendars of users with a key (new writes; stored ones in the background)",
			check: oneOf("0", "1"), after: davSealAfter},
		mtaStsKey: {help: "MTA-STS mode of every hosted domain: testing, enforce or none", check: func(_ *cli, _ context.Context, v string) error {
			if !mailsec.ValidMode(v) {
				return errors.New("testing, enforce or none")
			}
			return nil
		}, get: mtaStsGet, set: mtaStsSet, after: mtaStsAfter},
		"discord.early_adopter_count": {help: "the first N accounts get Early Adopter", check: func(_ *cli, _ context.Context, v string) error {
			if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 100000 {
				return errors.New("a number from 0 to 100000")
			}
			return nil
		}},
		billing.SettingSalesBookingURL: {help: "https URL of the booking page for custom plan calls (empty = none)",
			check: func(_ *cli, _ context.Context, v string) error { return billing.CheckSalesBookingURL(v) }},
		billing.SettingTrialEnabled: {help: "1 = eligible free accounts may start the 14-day Business trial (no card), as on the admin billing page",
			check: oneOf("0", "1")},
		billing.SettingSalesEmail: {help: "address for custom plan requests (empty = sales@ or support@ the web app's domain)",
			check: func(_ *cli, _ context.Context, v string) error { return billing.CheckSalesEmail(v) }},
		auth.SettingRequireAdminMFA: {help: "1 = every team role needs two-factor sign-in", check: func(c *cli, ctx context.Context, v string) error {
			if err := oneOf("0", "1")(c, ctx, v); err != nil || v == "0" {
				return err
			}
			// As on the settings page: not before the owner can still get in.
			owner, err := c.st.Owner(ctx)
			if err != nil {
				return errors.New("name an owner first (uplancemail user role <email> owner)")
			}
			on, err := auth.New(c.st, auth.Options{}).MFAEnabled(ctx, owner.ID)
			if err != nil {
				return err
			}
			if !on {
				return fmt.Errorf("the owner %s must turn on two-factor sign-in first", owner.Email)
			}
			return nil
		}},
	}
	help := map[string]string{
		"discord.role_verified": "Discord role for every linked account", "discord.role_early_adopter": "Discord role for early adopters",
		"discord.role_team": "Discord role for owner and admins", "discord.role_moderator": "Discord role for moderators",
		"discord.role_support": "Discord role for support",
	}
	for _, k := range discordRoleKeys {
		key := k
		m[key] = settingRule{help: help[key] + " (id, empty = none)", check: func(c *cli, ctx context.Context, v string) error { return discordRole(c, ctx, key, v) }}
	}
	return m
}()

func settingKeys() []string {
	keys := make([]string, 0, len(settingRules))
	for k := range settingRules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (c *cli) settingList(args []string) error {
	if err := c.open("setting list", args, 0, "", nil); err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "KEY\tVALUE\tMEANING")
	for _, k := range settingKeys() {
		v, ok, err := readSetting(c, context.Background(), k)
		if err != nil {
			return err
		}
		if !ok {
			v = "(unset)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", k, v, settingRules[k].help)
	}
	return w.Flush()
}

func (c *cli) settingGet(args []string) error {
	if err := c.open("setting get", args, 1, "<key>", nil); err != nil {
		return err
	}
	if _, known := settingRules[c.args[0]]; !known {
		return fmt.Errorf("unknown setting %q (see uplancemail setting list)", c.args[0])
	}
	v, _, err := readSetting(c, context.Background(), c.args[0])
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, v)
	return nil
}

func (c *cli) settingSet(args []string) error {
	if err := c.open("setting set", args, 2, "<key> <value>", nil); err != nil {
		return err
	}
	ctx := context.Background()
	key, value := c.args[0], strings.TrimSpace(c.args[1])
	rule, known := settingRules[key]
	if !known {
		return fmt.Errorf("unknown setting %q (see uplancemail setting list)", key)
	}
	if err := rule.check(c, ctx, value); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	before, _, _ := readSetting(c, ctx, key)
	if rule.set != nil {
		if err := rule.set(c, ctx, value); err != nil {
			return err
		}
	} else if err := c.st.SetSetting(ctx, key, value); err != nil {
		return err
	}
	c.audit("setting.set", key, map[string]any{"from": before, "to": value})
	fmt.Fprintf(c.out, "%s = %q\n", key, value)
	if rule.after != nil {
		rule.after(c, ctx)
	}
	return nil
}
