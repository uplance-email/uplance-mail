package notices

// Texts of the notices that tell an account about something the team or the
// system did or found, with what it means and how to fix it: takedowns and
// removed forwards (statements of reasons), and the informational kinds
// (bounces, a lifted restriction, a DKIM key due, a released domain,
// contacts over their limit).

import (
	"fmt"
	"strings"

	"uplancemail/internal/legal/terms"
)

// ReportCategories are the categories a takedown may name: the kinds of
// illegal content of the report form (internal/support.ReportCategories)
// plus "abuse" for spam, phishing or other abuse reported from outside
// (an abuse desk, a takedown service).
var ReportCategories = []string{"csam", "terrorism", "hate_violence", "fraud_phishing", "malware_spam",
	"ip_infringement", "privacy_personal", "other", "abuse"}

var categoryNames = map[string][2]string{ // de, en
	"csam":             {"Darstellungen sexuellen Missbrauchs von Kindern", "child sexual abuse material"},
	"terrorism":        {"terroristische Inhalte", "terrorist content"},
	"hate_violence":    {"Hassrede, Aufrufe zu Gewalt oder Drohungen", "hate speech, incitement to violence or threats"},
	"fraud_phishing":   {"Betrug oder Phishing", "fraud or phishing"},
	"malware_spam":     {"Schadsoftware oder Spam", "malware or spam"},
	"ip_infringement":  {"Verletzung geistigen Eigentums", "intellectual property infringement"},
	"privacy_personal": {"Verletzung der Privatsphäre oder personenbezogener Daten", "a privacy or personal data violation"},
	"other":            {"sonstige rechtswidrige Inhalte", "other illegal content"},
	"abuse":            {"Missbrauch (Spam, Phishing oder Ähnliches)", "abuse (spam, phishing or similar)"},
}

func categoryText(lang, c string) string {
	n, ok := categoryNames[c]
	if !ok {
		return ""
	}
	if lang == "en" {
		return n[1]
	}
	return n[0]
}

// takedown is the statement of reasons for something a moderator took down
// or restricted after a report. The notifier is never named.
func takedown(lang, ref string, f Facts) statement {
	section := f.Section
	if section != terms.SectionIllegal {
		section = terms.SectionAbuse
	}
	cat := categoryText(lang, f.Category)
	if lang == "en" {
		facts := fmt.Sprintf("We received a report that %s was used for %s.", f.Target, orDefault(cat, "content or activity that breaks our terms of use"))
		if section == terms.SectionIllegal {
			facts = fmt.Sprintf("We received a notice of illegal content (Article 16 of the Digital Services Act) about %s, reporting %s.",
				f.Target, orDefault(cat, "illegal content"))
		}
		if f.Note != "" {
			facts += " Our assessment: " + f.Note
		} else {
			facts += " We checked the report and found it to be well founded."
		}
		duration := "Until a moderator lifts it. Once the cause is gone, tell us (reply to this message) and we check again."
		if f.Duration == DurationPermanent {
			duration = "Permanent."
		}
		auto := "A person on our team checked the report and decided; it was not an automated decision."
		if f.AutomatedDetection {
			auto = "Automated checks helped to detect it; a person on our team decided."
		}
		return statement{
			title:     "We took action after a report about " + f.Target,
			decision:  fmt.Sprintf("After a report about %s we did the following: %s", f.Target, f.Measure),
			scope:     "Only what is named above. Everything else in your account keeps working unless the measure says otherwise.",
			duration:  duration,
			facts:     facts,
			automated: auto,
			section:   section,
			help: "Remove or fix what the report is about. If you did not send or publish it yourself, someone may have access to your account: " +
				"change your password, end sessions and delete app passwords you do not recognise ({base}/settings/security), and check the " +
				"forwards and filters of the address. Then reply to this message and tell us what you changed, so we can lift the measure.",
		}
	}
	facts := fmt.Sprintf("Uns wurde gemeldet, dass %s für %s genutzt wurde.", f.Target, orDefault(cat, "Inhalte oder Handlungen, die gegen unsere Nutzungsbedingungen verstoßen"))
	if section == terms.SectionIllegal {
		facts = fmt.Sprintf("Uns hat eine Meldung rechtswidriger Inhalte (Art. 16 des Gesetzes über digitale Dienste) zu %s erreicht: %s.",
			f.Target, orDefault(cat, "rechtswidrige Inhalte"))
	}
	if f.Note != "" {
		facts += " Unsere Bewertung: " + f.Note
	} else {
		facts += " Wir haben die Meldung geprüft und halten sie für begründet."
	}
	duration := "Bis ein Moderator sie aufhebt. Sobald die Ursache behoben ist, sag uns Bescheid (antworte auf diese Nachricht), dann prüfen wir erneut."
	if f.Duration == DurationPermanent {
		duration = "Dauerhaft."
	}
	auto := "Ein Mensch aus unserem Team hat die Meldung geprüft und entschieden; eine automatisierte Entscheidung lag nicht vor."
	if f.AutomatedDetection {
		auto = "Automatische Prüfungen haben zur Erkennung beigetragen; entschieden hat ein Mensch aus unserem Team."
	}
	return statement{
		title:     "Maßnahme nach einer Meldung zu " + f.Target,
		decision:  fmt.Sprintf("Nach einer Meldung zu %s haben wir Folgendes getan: %s", f.Target, f.Measure),
		scope:     "Nur das oben Genannte. Alles andere in deinem Konto funktioniert weiter, soweit die Maßnahme nichts anderes sagt.",
		duration:  duration,
		facts:     facts,
		automated: auto,
		section:   section,
		help: "Entferne oder behebe, worum es in der Meldung geht. Hast du das nicht selbst verschickt oder veröffentlicht, hat womöglich jemand " +
			"Zugriff auf dein Konto: Passwort ändern, Sitzungen beenden und unbekannte App-Passwörter löschen ({base}/settings/security) " +
			"und die Weiterleitungen und Filter der Adresse prüfen. Antworte danach auf diese Nachricht und schreib, was du geändert hast, " +
			"damit wir die Maßnahme aufheben können.",
	}
}

// forwardRemoved: a moderator removed an outside forward kept for review.
func forwardRemoved(lang, ref string, f Facts) statement {
	if lang == "en" {
		facts := "The forward existed before outside forwards had to be confirmed by their recipient, so it was kept for a review by our team. " +
			"A moderator decided not to keep it."
		if f.Note != "" {
			facts += " The moderator's note: " + f.Note
		}
		return statement{
			title:     "Forward of " + f.Target + " removed",
			decision:  fmt.Sprintf("We removed the forward from %s to %s.", f.Target, f.Email),
			scope:     "Only this forward. Mail to the address no longer goes to that outside address; if the address had no other destination, it was deleted.",
			duration:  "Final for this forward. You may set it up again; its recipient then has to confirm it.",
			facts:     facts,
			automated: "A person on our team decided; it was not an automated decision.",
			section:   terms.SectionAbuse,
			help:      "If you still want the forward, add it again under Settings > Forwarding ({base}/settings/forwarding) or on the domain's page ({base}/domains); the recipient confirms it with one click.",
		}
	}
	facts := "Die Weiterleitung bestand schon, bevor Weiterleitungen nach außen vom Empfänger bestätigt werden mussten; deshalb wurde sie zur Prüfung " +
		"durch unser Team vorgemerkt. Ein Moderator hat entschieden, sie nicht beizubehalten."
	if f.Note != "" {
		facts += " Anmerkung des Moderators: " + f.Note
	}
	return statement{
		title:     "Weiterleitung von " + f.Target + " entfernt",
		decision:  fmt.Sprintf("Wir haben die Weiterleitung von %s an %s entfernt.", f.Target, f.Email),
		scope:     "Nur diese Weiterleitung. E-Mails an die Adresse gehen nicht mehr an diese externe Adresse; hatte die Adresse kein anderes Ziel, wurde sie gelöscht.",
		duration:  "Endgültig für diese Weiterleitung. Du kannst sie neu einrichten; der Empfänger muss sie dann bestätigen.",
		facts:     facts,
		automated: "Entschieden hat ein Mensch aus unserem Team; eine automatisierte Entscheidung lag nicht vor.",
		section:   terms.SectionAbuse,
		help:      "Willst du die Weiterleitung behalten, richte sie unter Einstellungen > Weiterleitung ({base}/settings/forwarding) oder auf der Seite der Domain ({base}/domains) neu ein; der Empfänger bestätigt sie mit einem Klick.",
	}
}

// infoRenderers render the informational kinds (Informational).
var infoRenderers = map[string]func(lang, ref string, f Facts) (string, string){
	KindBounceFlagged:     renderBounceFlagged,
	KindRestored:          renderRestored,
	KindDKIMRotationDue:   renderDKIMRotationDue,
	KindDomainReleased:    renderDomainReleased,
	KindContactsOverLimit: renderContactsOverLimit,
}

// footer ends an informational notice.
func footer(b *strings.Builder, lang, ref string) {
	if lang == "en" {
		fmt.Fprintf(b, "If you need help, reply to this message.\n\nNotice %s\n-- Uplance Mail\n", ref)
		return
	}
	fmt.Fprintf(b, "Wenn du Hilfe brauchst, antworte einfach auf diese Nachricht.\n\nMitteilung %s\n-- Uplance Mail\n", ref)
}

func renderBounceFlagged(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		fmt.Fprintf(&b, "In the last 24 hours, %d of the %d recipients you sent mail to could not be reached: their mail servers sent the messages back.\n\n",
			f.Bounces, f.Sent)
		b.WriteString("What this means: a high share of undeliverable mail is what spam looks like to other providers. If it goes on, they start " +
			"rejecting or filtering mail from our servers, also yours. ")
		if f.Held {
			b.WriteString("Until someone on our team has looked at it, new outgoing mail from your account waits for a short review before it is sent; " +
				"you get a notice for each held message.\n\n")
		} else {
			b.WriteString("Nothing is restricted for now, but if it continues, sending may be limited.\n\n")
		}
		b.WriteString("How to fix it:\n\n" +
			"1. Look at the returned messages (\"Undelivered Mail\" or \"Delivery Status Notification\" in your inbox): they name the addresses that failed.\n" +
			"2. Remove addresses that do not exist (any more) from your contacts and mailing lists, and correct typos.\n" +
			"3. Do not send to bought or old address lists; for newsletters, ask people to confirm their address (double opt-in).\n" +
			"4. If you did not send these messages, someone may be using your account: change your password, end sessions and delete app " +
			"passwords you do not recognise ({base}/settings/security), and check your Sent folder.\n\n")
		footer(&b, lang, ref)
		return "Many of your messages could not be delivered", b.String()
	}
	fmt.Fprintf(&b, "In den letzten 24 Stunden waren %d von %d Empfängern, denen du geschrieben hast, nicht erreichbar: Ihre Mailserver haben die Nachrichten zurückgeschickt.\n\n",
		f.Bounces, f.Sent)
	b.WriteString("Was das bedeutet: Ein hoher Anteil unzustellbarer Mails sieht für andere Anbieter wie Spam aus. Hält das an, lehnen sie Mails " +
		"von unseren Servern ab oder filtern sie, auch deine. ")
	if f.Held {
		b.WriteString("Bis jemand aus unserem Team draufgeschaut hat, wartet neue ausgehende Post aus deinem Konto vor dem Versand kurz auf eine Prüfung; " +
			"zu jeder zurückgehaltenen Nachricht bekommst du eine Mitteilung.\n\n")
	} else {
		b.WriteString("Eingeschränkt ist vorerst nichts; hält es an, kann der Versand begrenzt werden.\n\n")
	}
	b.WriteString("So behebst du es:\n\n" +
		"1. Sieh dir die Rückläufer an („Undelivered Mail“ oder „Unzustellbar“ in deinem Posteingang): Darin stehen die Adressen, die nicht funktioniert haben.\n" +
		"2. Entferne Adressen, die es nicht (mehr) gibt, aus Kontakten und Verteilerlisten, und korrigiere Tippfehler.\n" +
		"3. Schreib keine gekauften oder alten Adresslisten an; lass bei Newslettern die Adresse bestätigen (Double-Opt-in).\n" +
		"4. Hast du diese Nachrichten nicht selbst verschickt, nutzt womöglich jemand dein Konto: Passwort ändern, Sitzungen beenden und " +
		"unbekannte App-Passwörter löschen ({base}/settings/security) und den Ordner Gesendet prüfen.\n\n")
	footer(&b, lang, ref)
	return "Viele deiner Nachrichten waren unzustellbar", b.String()
}

func renderRestored(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		title, what := "Sending works again", "We lifted the suspension of sending from your account. You can send mail again from the web app and your mail apps."
		if f.Restored == RestoredAccount {
			title, what = "Your account is active again", "We lifted the suspension of your account. You can sign in and send mail again."
		}
		fmt.Fprintf(&b, "%s\n\n", what)
		b.WriteString("Earlier blocks no longer count. To keep it this way, follow the steps from our earlier notice, and make sure only you " +
			"can use the account: a strong password and two-factor authentication ({base}/settings/security).\n\n")
		footer(&b, lang, ref)
		return title, b.String()
	}
	title, what := "Du kannst wieder senden", "Wir haben die Versandsperre deines Kontos aufgehoben. Du kannst wieder E-Mails aus der Web-App und deinen Mail-Programmen verschicken."
	if f.Restored == RestoredAccount {
		title, what = "Dein Konto ist wieder aktiv", "Wir haben die Sperre deines Kontos aufgehoben. Du kannst dich wieder anmelden und E-Mails verschicken."
	}
	fmt.Fprintf(&b, "%s\n\n", what)
	b.WriteString("Frühere Sperren zählen nicht mehr. Damit es so bleibt, beachte die Schritte aus unserer früheren Mitteilung und sorg dafür, " +
		"dass nur du das Konto nutzen kannst: ein starkes Passwort und Zwei-Faktor-Anmeldung ({base}/settings/security).\n\n")
	footer(&b, lang, ref)
	return title, b.String()
}

func renderDKIMRotationDue(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		fmt.Fprintf(&b, "The DKIM key that signs mail from your domain %s has been in use since %s, longer than the recommended %d days.\n\n",
			f.Domain, fmtTime(f.Since, lang), f.MaxAgeDays)
		b.WriteString("What this means: nothing is broken, your mail is still signed and delivered. Replacing the key now and then limits the " +
			"damage if it ever leaked. Nothing changes by itself.\n\n")
		b.WriteString("How to rotate it:\n\n" +
			"1. Open the domain under Domains ({base}/domains) and start the key rotation in the DKIM section.\n" +
			"2. Add the new DKIM record it shows at your DNS provider. Keep the old one for now.\n" +
			"3. When the page shows the new record as found, activate the new key. The old one stays valid for a while, so no mail in transit fails, " +
			"and is then retired; you can delete its DNS record after that.\n\n")
		footer(&b, lang, ref)
		return fmt.Sprintf("Time to replace the DKIM key of %s", f.Domain), b.String()
	}
	fmt.Fprintf(&b, "Der DKIM-Schlüssel, mit dem Mails deiner Domain %s signiert werden, ist seit %s in Gebrauch, länger als die empfohlenen %d Tage.\n\n",
		f.Domain, fmtTime(f.Since, lang), f.MaxAgeDays)
	b.WriteString("Was das bedeutet: Kaputt ist nichts, deine Mails werden weiter signiert und zugestellt. Den Schlüssel ab und zu zu tauschen " +
		"begrenzt den Schaden, falls er je in falsche Hände gerät. Von selbst ändert sich nichts.\n\n")
	b.WriteString("So tauschst du ihn:\n\n" +
		"1. Öffne die Domain unter Domains ({base}/domains) und starte im Abschnitt DKIM den Schlüsseltausch.\n" +
		"2. Trag den neuen DKIM-Eintrag, den die Seite zeigt, bei deinem DNS-Anbieter ein. Den alten lässt du vorerst stehen.\n" +
		"3. Sobald die Seite den neuen Eintrag als gefunden zeigt, aktivierst du den neuen Schlüssel. Der alte bleibt noch eine Weile gültig, " +
		"damit keine Mail unterwegs scheitert, und wird dann stillgelegt; danach kannst du seinen DNS-Eintrag löschen.\n\n")
	footer(&b, lang, ref)
	return fmt.Sprintf("Zeit, den DKIM-Schlüssel von %s zu tauschen", f.Domain), b.String()
}

func renderDomainReleased(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		if f.Cause == CauseClaimExpired {
			fmt.Fprintf(&b, "You added the domain %s but did not verify it in time. Another account has now added it, so it was removed from your account.\n\n", f.Domain)
		} else {
			fmt.Fprintf(&b, "You added the domain %s but had not verified it yet. Another account verified it first by setting the DNS record, "+
				"so the domain now belongs to that account and was removed from yours.\n\n", f.Domain)
		}
		b.WriteString("Nothing else of yours was affected: no mailboxes or addresses existed on the unverified domain.\n\n")
		b.WriteString("If the domain is yours: only someone who can change its DNS records can verify it. Check who has access to the domain " +
			"at your registrar and DNS provider, change those passwords if needed, and reply to this message so we can look at it with you.\n\n")
		footer(&b, lang, ref)
		return fmt.Sprintf("The domain %s was removed from your account", f.Domain), b.String()
	}
	if f.Cause == CauseClaimExpired {
		fmt.Fprintf(&b, "Du hattest die Domain %s hinzugefügt, aber nicht rechtzeitig bestätigt. Inzwischen hat ein anderes Konto sie hinzugefügt; "+
			"deshalb wurde sie aus deinem Konto entfernt.\n\n", f.Domain)
	} else {
		fmt.Fprintf(&b, "Du hattest die Domain %s hinzugefügt, aber noch nicht bestätigt. Ein anderes Konto hat sie zuerst über den DNS-Eintrag "+
			"bestätigt; sie gehört jetzt zu diesem Konto und wurde aus deinem entfernt.\n\n", f.Domain)
	}
	b.WriteString("Sonst ist bei dir nichts betroffen: Auf der unbestätigten Domain gab es keine Postfächer oder Adressen.\n\n")
	b.WriteString("Wenn es deine Domain ist: Bestätigen kann sie nur, wer ihre DNS-Einträge ändern kann. Prüf, wer bei deinem Registrar und " +
		"DNS-Anbieter Zugriff auf die Domain hat, ändere dort gegebenenfalls die Passwörter und antworte auf diese Nachricht, dann sehen wir uns das mit dir an.\n\n")
	footer(&b, lang, ref)
	return fmt.Sprintf("Die Domain %s wurde aus deinem Konto entfernt", f.Domain), b.String()
}

func renderContactsOverLimit(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	used, limit := mib(lang, f.Bytes), mib(lang, f.Limit)
	if lang == "en" {
		fmt.Fprintf(&b, "Your contacts and calendars now take %s MB; your plan includes %s MB for them. This happened when we encrypted them "+
			"(encrypted entries are a bit larger than plain ones).\n\n", used, limit)
		b.WriteString("What this means: everything stays, and you can still read, edit and delete entries. New contacts, events or larger photos " +
			"cannot be saved until there is room again, also not from your phone or calendar app.\n\n")
		b.WriteString("How to fix it:\n\n" +
			"1. Delete contacts and calendars you no longer need ({base}/contacts, {base}/calendar); large contact photos and old calendars " +
			"with many past events take the most room.\n" +
			"2. Or move to a plan with more room: {base}/settings/plan\n\n")
		footer(&b, lang, ref)
		return "Your contacts and calendars are over their storage limit", b.String()
	}
	fmt.Fprintf(&b, "Deine Kontakte und Kalender belegen jetzt %s MB; dein Plan enthält dafür %s MB. Das ist beim Verschlüsseln passiert "+
		"(verschlüsselte Einträge sind etwas größer als unverschlüsselte).\n\n", used, limit)
	b.WriteString("Was das bedeutet: Alles bleibt erhalten, und du kannst Einträge weiter lesen, bearbeiten und löschen. Neue Kontakte, Termine " +
		"oder größere Fotos lassen sich erst wieder speichern, wenn Platz frei ist, auch nicht vom Handy oder aus dem Kalenderprogramm.\n\n")
	b.WriteString("So behebst du es:\n\n" +
		"1. Lösche Kontakte und Kalender, die du nicht mehr brauchst ({base}/contacts, {base}/calendar); große Kontaktfotos und alte Kalender " +
		"mit vielen vergangenen Terminen belegen am meisten Platz.\n" +
		"2. Oder wechsle in einen Plan mit mehr Platz: {base}/settings/plan\n\n")
	footer(&b, lang, ref)
	return "Deine Kontakte und Kalender sind über dem Speicherlimit", b.String()
}

// mib formats bytes as MB with one decimal (a decimal comma in German).
func mib(lang string, n int64) string {
	s := fmt.Sprintf("%.1f", float64(n)/(1<<20))
	if lang != "en" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
