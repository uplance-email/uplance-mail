package accounts

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Europe/Berlin for the times in the mails, on every platform
)

// The texts of the mails this package sends (password reset, recovery
// address and forwarding confirmations, the notice of a new app password),
// in the recipient account's language:
// the preference web.language ("de" | "en"). When it is automatic ("") or
// unset, the language the browser that asked for the mail prefers
// (Accept-Language, as the web app's automatic choice), German when that
// names neither.

const (
	langDE = "de"
	langEN = "en"
)

type browserLangKey struct{}

// withBrowserLang is r's context with the browser's language (de, en or "")
// for mailLang.
func withBrowserLang(r *http.Request) context.Context {
	return context.WithValue(r.Context(), browserLangKey{}, acceptLang(r.Header.Get("Accept-Language")))
}

// acceptLang picks de or en from an Accept-Language header by preference
// ("" when it names neither).
func acceptLang(h string) string {
	type tag struct {
		lang string
		q    float64
	}
	var tags []tag
	for _, part := range strings.Split(h, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "-")
		if (primary == langDE || primary == langEN) && q > 0 {
			tags = append(tags, tag{primary, q})
		}
	}
	sort.SliceStable(tags, func(a, b int) bool { return tags[a].q > tags[b].q })
	if len(tags) == 0 {
		return ""
	}
	return tags[0].lang
}

// mailLang is the language of the system mail about user userID: the
// account's setting, else the requesting browser's (withBrowserLang), else
// German.
func (h *handler) mailLang(ctx context.Context, userID int64) string {
	if m, err := h.st.UserSettings(ctx, userID); err == nil && validLanguage(m[prefLanguage]) && m[prefLanguage] != "" {
		return m[prefLanguage]
	}
	if l, _ := ctx.Value(browserLangKey{}).(string); l != "" {
		return l
	}
	return langDE
}

// mailText is one system mail; {name} placeholders are filled by render.
type mailText struct{ subject, body string }

var mailTexts = map[string]map[string]mailText{
	"reset": {
		langEN: {
			subject: "Reset your password",
			body: "Hello,\n\nSomeone asked to reset the password of {email}.\n\n" +
				"Choose a new password here (the link works once, for 30 minutes):\n{link}\n\n" +
				"If this was not you, ignore this message: your password stays as it is.\n\n-- {brand}\n",
		},
		langDE: {
			subject: "Setz dein Passwort zurück",
			body: "Hallo,\n\njemand möchte das Passwort von {email} zurücksetzen.\n\n" +
				"Wähl hier ein neues Passwort (der Link funktioniert einmal, 30 Minuten lang):\n{link}\n\n" +
				"Warst du das nicht, ignorier diese Nachricht: Dein Passwort bleibt, wie es ist.\n\n-- {brand}\n",
		},
	},
	"recovery": {
		langEN: {
			subject: "Confirm your recovery address",
			body: "Hello,\n\n{email} wants to use this address to recover its password.\n\n" +
				"Confirm it here (the link works for 48 hours):\n{link}\n\n" +
				"If you did not ask for this, ignore this message and nothing changes.\n\n-- {brand}\n",
		},
		langDE: {
			subject: "Bestätige deine Wiederherstellungsadresse",
			body: "Hallo,\n\n{email} möchte diese Adresse nutzen, um das Passwort wiederherzustellen.\n\n" +
				"Bestätige sie hier (der Link funktioniert 48 Stunden lang):\n{link}\n\n" +
				"Hast du das nicht angefordert, ignorier diese Nachricht. Dann ändert sich nichts.\n\n-- {brand}\n",
		},
	},
	// A security notice: an app password signs mail apps in without the
	// second factor, so the user hears of every new one (name and time, nothing else).
	"apppassword": {
		langEN: {
			subject: "New app password for {email}",
			body: "Hello,\n\na new app password was created for {email} on {time}: \"{name}\".\n\n" +
				"Apps sign in with it, without the second factor, for: {scopes}.\n\n" +
				"If this was you, there is nothing to do. If it was not, change your password right away: " +
				"that revokes every app password too.\n{link}\n\n-- {brand}\n",
		},
		langDE: {
			subject: "Neues App-Passwort für {email}",
			body: "Hallo,\n\nfür {email} wurde am {time} ein neues App-Passwort angelegt: „{name}“.\n\n" +
				"Damit melden sich Apps ohne zweiten Faktor an, für: {scopes}.\n\n" +
				"Warst du das, musst du nichts tun. Warst du das nicht, ändere sofort dein Passwort: " +
				"Das widerruft auch alle App-Passwörter.\n{link}\n\n-- {brand}\n",
		},
	},
	// A document waits for the account's signature (esign.go): its title,
	// version and the link, nothing of its text.
	"signrequest": {
		langEN: {
			subject: "Please sign: {title}",
			body: "Hello,\n\n{email} is asked to sign the document \"{title}\" (version {version}).\n\n" +
				"Read and sign it in Uplance Mail, Settings, Documents:\n{link}\n\n" +
				"You sign with your typed name and your account password. Nothing is signed until you do.\n\n-- {brand}\n",
		},
		langDE: {
			subject: "Bitte unterschreiben: {title}",
			body: "Hallo,\n\n{email} wird gebeten, das Dokument „{title}“ (Version {version}) zu unterschreiben.\n\n" +
				"Lies und unterschreib es in Uplance Mail unter Einstellungen, Dokumente:\n{link}\n\n" +
				"Du unterschreibst mit deinem eingetippten Namen und deinem Kontopasswort. Ohne dich wird nichts unterschrieben.\n\n-- {brand}\n",
		},
	},
	"forward": {
		langEN: {
			subject: "Accept forwarded mail from {email}?",
			body: "Hello,\n\n{email} wants to forward its mail to this address ({target}).\n\n" +
				"Nothing is forwarded until you agree. To accept, open this link (it works for 7 days):\n{link}\n\n" +
				"If you don't know why you got this, ignore it: no mail will be forwarded to you.\n\n-- {brand}\n",
		},
		langDE: {
			subject: "Weitergeleitete E-Mails von {email} annehmen?",
			body: "Hallo,\n\n{email} möchte E-Mails an diese Adresse ({target}) weiterleiten.\n\n" +
				"Es wird nichts weitergeleitet, bevor du zustimmst. Zum Annehmen öffne diesen Link (er funktioniert 7 Tage lang):\n{link}\n\n" +
				"Weißt du nicht, worum es geht, ignorier diese Nachricht: Dann wird dir nichts weitergeleitet.\n\n-- {brand}\n",
		},
	},
}

// mailZone is the time zone of the times in the mails, as in the notices
// (internal/notices).
var mailZone = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.UTC
}()

// mailTime formats t for a mail in lang.
func mailTime(t time.Time, lang string) string {
	if lang == langEN {
		return t.In(mailZone).Format("2 January 2006, 15:04 MST")
	}
	return t.In(mailZone).Format("02.01.2006, 15:04 Uhr")
}

// render fills mail kind in lang with vars ("email", "link", ...).
func render(kind, lang string, vars map[string]string) (subject, body string) {
	m, ok := mailTexts[kind][lang]
	if !ok {
		m = mailTexts[kind][langDE]
	}
	pairs := make([]string, 0, 2*len(vars))
	for k, v := range vars {
		pairs = append(pairs, "{"+k+"}", v)
	}
	r := strings.NewReplacer(pairs...)
	return r.Replace(m.subject), r.Replace(m.body)
}
