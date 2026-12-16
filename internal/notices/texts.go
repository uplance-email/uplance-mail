package notices

// The texts of the notices, German and English. A statement of reasons
// (DSA Art. 17(3)) states the decision and its scope and duration, the
// facts, whether automated means detected it and whether they decided, the
// clause of the terms relied on (terms.Section*, an anchor of the terms
// page) and the redress. Links use "{base}", the public URL, filled in when
// the notice is shown or mailed.

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // Europe/Berlin for the times in the notices, on every platform

	"uplancemail/internal/legal/terms"
)

var berlin = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.UTC
}()

func fmtTime(t time.Time, lang string) string {
	if lang == "en" {
		return t.In(berlin).Format("2 January 2006, 15:04 MST")
	}
	return t.In(berlin).Format("02.01.2006, 15:04 Uhr")
}

// statement is one statement of reasons before rendering.
type statement struct {
	title     string
	decision  string // what we decided
	scope     string // what it covers and what not
	duration  string
	facts     string
	automated string // detection and decision by automated means
	section   string // terms.Section*
	help      string // optional: what the account can do now, before the redress
}

// texts renders each kind in a language; held is not a statement but the
// sender's choice (renderHeld).
var texts = map[string]func(lang, ref string, f Facts) statement{
	KindHeldRejected:      heldRejected,
	KindSendingSuspended:  sendingSuspended,
	KindAliasBlocked:      aliasBlocked,
	KindAccountSuspended:  accountSuspended,
	KindHeld:              nil,
	KindPlanEnding:        nil,
	KindDomainBlocklisted: nil,
	KindTakedown:          takedown,
	KindForwardRemoved:    forwardRemoved,
	KindBounceFlagged:     nil,
	KindRestored:          nil,
	KindDKIMRotationDue:   nil,
	KindDomainReleased:    nil,
	KindContactsOverLimit: nil,
}

// render returns the title and body of a notice.
func render(lang, kind, ref string, f Facts) (title, body string) {
	if kind == KindHeld {
		return renderHeld(lang, ref, f)
	}
	if kind == KindPlanEnding {
		return renderPlanEnding(lang, ref, f)
	}
	if kind == KindDomainBlocklisted {
		return renderDomainBlocklisted(lang, ref, f)
	}
	if r, ok := infoRenderers[kind]; ok {
		return r(lang, ref, f)
	}
	return renderStatement(lang, ref, texts[kind](lang, ref, f))
}

var sectionNames = map[string][2]string{ // de, en
	terms.SectionAbuse:      {"Missbrauch", "Abuse"},
	terms.SectionSuspension: {"Sperrung von Konten", "Restricting accounts"},
	terms.SectionIllegal:    {"Rechtswidrige Inhalte", "Illegal content"},
	terms.SectionRedress:    {"Einspruch", "Complaints"},
}

func renderStatement(lang, ref string, s statement) (string, string) {
	var b strings.Builder
	name := sectionNames[s.section]
	link := terms.SectionURL("{base}", lang, s.section)
	if lang == "en" {
		fmt.Fprintf(&b, "%s\n\n", s.decision)
		fmt.Fprintf(&b, "Scope: %s\n", s.scope)
		fmt.Fprintf(&b, "Duration: %s\n\n", s.duration)
		fmt.Fprintf(&b, "Facts: %s\n\n", s.facts)
		fmt.Fprintf(&b, "Automated means: %s\n\n", s.automated)
		fmt.Fprintf(&b, "Ground: our terms of use, section \"%s\": %s\n\n", name[1], link)
		if s.help != "" {
			fmt.Fprintf(&b, "What you can do: %s\n\n", s.help)
		}
		fmt.Fprintf(&b, "Complaint: if you think this decision is wrong, reply to this message or write to us in the app "+
			"({base}/notices, \"Appeal\") and quote the number %s. A person on our team reviews your complaint and answers you. "+
			"We do not offer out-of-court dispute settlement; you may take the matter to court.\n\n", ref)
		fmt.Fprintf(&b, "This notice is a statement of reasons under Article 17 of Regulation (EU) 2022/2065 (Digital Services Act). "+
			"You also find it in the app: {base}/notices\n\nNotice %s\n-- Uplance Mail\n", ref)
		return s.title, b.String()
	}
	fmt.Fprintf(&b, "%s\n\n", s.decision)
	fmt.Fprintf(&b, "Umfang: %s\n", s.scope)
	fmt.Fprintf(&b, "Dauer: %s\n\n", s.duration)
	fmt.Fprintf(&b, "Sachverhalt: %s\n\n", s.facts)
	fmt.Fprintf(&b, "Automatisierte Mittel: %s\n\n", s.automated)
	fmt.Fprintf(&b, "Grundlage: unsere Nutzungsbedingungen, Abschnitt „%s“: %s\n\n", name[0], link)
	if s.help != "" {
		fmt.Fprintf(&b, "Was du tun kannst: %s\n\n", s.help)
	}
	fmt.Fprintf(&b, "Einspruch: Wenn du die Entscheidung für falsch hältst, antworte auf diese Nachricht oder schreib uns in der App "+
		"({base}/notices, „Einspruch einlegen“) und nenn die Nummer %s. Ein Mensch aus unserem Team prüft deinen Einspruch und antwortet dir. "+
		"Eine außergerichtliche Streitbeilegung bieten wir nicht an; der Weg zu den Gerichten steht dir offen.\n\n", ref)
	fmt.Fprintf(&b, "Diese Mitteilung ist eine Begründung nach Art. 17 der Verordnung (EU) 2022/2065 (Gesetz über digitale Dienste). "+
		"Du findest sie auch in der App: {base}/notices\n\nMitteilung %s\n-- Uplance Mail\n", ref)
	return s.title, b.String()
}

// reasonText names the scan's findings ("" for none).
func reasonText(lang string, reasons []string) string {
	words := map[string][2]string{
		ReasonBlocklist:     {"sie verlinkt eine Domain, die auf einer Spam-Sperrliste steht", "it links to a domain on a spam block list"},
		ReasonPhishing:      {"sie sieht nach Phishing aus", "it looks like phishing"},
		ReasonImpersonation: {"der Absendername gibt sich als bekanntes Unternehmen aus", "the sender name impersonates a well-known company"},
		ReasonBulk:          {"sie sieht nach Massen-E-Mail aus", "it looks like mass mail"},
		ReasonNewAccount:    {"ein noch neues Konto verschickt Links", "a still new account is sending links"},
		ReasonAttachment:    {"sie hat einen gefährlichen Anhang", "it carries a dangerous attachment"},
		ReasonMalware:       {"ein Anhang enthält Schadsoftware", "an attachment contains malware"},
		ReasonScanError:     {"die Virenprüfung konnte nicht laufen", "the virus scan could not run"},
	}
	i := 0
	if lang == "en" {
		i = 1
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range reasons {
		if w, ok := words[r]; ok && !seen[r] {
			seen[r] = true
			out = append(out, w[i])
		}
	}
	return strings.Join(out, "; ")
}

// domainList names up to five recipient domains.
func domainList(lang string, ds []string) string {
	if len(ds) == 0 {
		return ""
	}
	shown := ds
	if len(shown) > 5 {
		shown = shown[:5]
	}
	s := strings.Join(shown, ", ")
	if more := len(ds) - len(shown); more > 0 {
		if lang == "en" {
			s += fmt.Sprintf(" and %d more", more)
		} else {
			s += fmt.Sprintf(" und %d weitere", more)
		}
	}
	return s
}

// message describes a message by its traffic data only.
func message(lang string, f Facts) string {
	doms := domainList(lang, f.Domains)
	if lang == "en" {
		s := fmt.Sprintf("your email of %s to %d recipient%s", fmtTime(f.At, lang), f.Rcpts, plural(f.Rcpts))
		if doms != "" {
			s += " (" + doms + ")"
		}
		return s
	}
	s := fmt.Sprintf("deine E-Mail vom %s an %d Empfänger", fmtTime(f.At, lang), f.Rcpts)
	if doms != "" {
		s += " (" + doms + ")"
	}
	return s
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func capFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	return strings.ToUpper(string(r[0])) + string(r[1:])
}

// renderHeld is the notice to the sender of a held message: what we know
// of it, why it is held, and the two choices with the deadline.
func renderHeld(lang, ref string, f Facts) (string, string) {
	why := reasonText(lang, f.Reasons)
	var b strings.Builder
	if lang == "en" {
		fmt.Fprintf(&b, "%s was held by our automated check of outgoing mail and has not been sent yet.\n", capFirst(message(lang, f)))
		if why != "" {
			fmt.Fprintf(&b, "Reason given by the automated check: %s.\n", why)
		}
		b.WriteString("\nBecause of the secrecy of telecommunications, our team does not see the content (subject, text, attachments), " +
			"only the sender, the number and domains of the recipients, the size, the time and the result of the automated check. You decide:\n\n")
		b.WriteString("- Allow a review: a moderator may look at the subject, the recipients, the beginning of the text (at most 1,000 characters) " +
			"and the names of the attachments of this one message to decide. Every access is logged.\n")
		b.WriteString("- Withdraw: the message is not sent and is deleted; we put a copy into your drafts.\n\n")
		fmt.Fprintf(&b, "Both are in the app: {base}/notices\n")
		fmt.Fprintf(&b, "If you do not answer by %s, a moderator decides on these data and the result of the automated check alone.\n\n", fmtTime(f.Deadline, lang))
		fmt.Fprintf(&b, "Notice %s\n-- Uplance Mail\n", ref)
		return "Your message is held", b.String()
	}
	fmt.Fprintf(&b, "%s wurde von unserer automatischen Prüfung ausgehender E-Mails zurückgehalten und noch nicht verschickt.\n", capFirst(message(lang, f)))
	if why != "" {
		fmt.Fprintf(&b, "Grund laut automatischer Prüfung: %s.\n", why)
	}
	b.WriteString("\nWegen des Fernmeldegeheimnisses sieht unser Team den Inhalt (Betreff, Text, Anhänge) nicht, sondern nur den Absender, " +
		"Zahl und Domains der Empfänger, die Größe, die Zeit und das Ergebnis der automatischen Prüfung. Du entscheidest:\n\n")
	b.WriteString("- Prüfung erlauben: Ein Moderator darf Betreff, Empfänger, den Anfang des Textes (höchstens 1.000 Zeichen) und die Namen " +
		"der Anhänge dieser einen Nachricht ansehen, um zu entscheiden. Jeder Zugriff wird protokolliert.\n")
	b.WriteString("- Zurückziehen: Die Nachricht wird nicht verschickt und gelöscht; eine Kopie legen wir in deine Entwürfe.\n\n")
	fmt.Fprintf(&b, "Beides geht in der App: {base}/notices\n")
	fmt.Fprintf(&b, "Antwortest du bis %s nicht, entscheidet ein Moderator nur anhand dieser Angaben und des Ergebnisses der automatischen Prüfung.\n\n",
		fmtTime(f.Deadline, lang))
	fmt.Fprintf(&b, "Mitteilung %s\n-- Uplance Mail\n", ref)
	return "Deine Nachricht wird zurückgehalten", b.String()
}

func heldRejected(lang, ref string, f Facts) statement {
	why := reasonText(lang, f.Reasons)
	if f.ExpiredDays > 0 {
		return heldExpired(lang, why, f)
	}
	if lang == "en" {
		facts := "Our automated check of outgoing mail held the message"
		if why != "" {
			facts += " (" + why + ")"
		}
		facts += ". "
		if f.Consented {
			facts += "With your consent a moderator looked at its content and found that it breaks our terms of use."
		} else {
			facts += "The moderator decided without seeing its content, on the traffic data (sender, number and domains of the recipients, " +
				"size, time) and the result of the automated check alone."
		}
		if f.Note != "" {
			facts += " The moderator's note: " + f.Note
		}
		return statement{
			title:     "Held message rejected",
			decision:  fmt.Sprintf("A moderator rejected %s. It will not be sent.", message(lang, f)),
			scope:     "This one message. Your account and your sending are not suspended by it; rejected messages do count toward the blocks after which sending is suspended automatically.",
			duration:  "Final for this message.",
			facts:     facts,
			automated: "The message was detected by automated means; the decision to reject it was made by a person.",
			section:   terms.SectionAbuse,
		}
	}
	facts := "Unsere automatische Prüfung ausgehender E-Mails hat die Nachricht zurückgehalten"
	if why != "" {
		facts += " (" + why + ")"
	}
	facts += ". "
	if f.Consented {
		facts += "Mit deiner Zustimmung hat ein Moderator den Inhalt angesehen und festgestellt, dass sie gegen unsere Nutzungsbedingungen verstößt."
	} else {
		facts += "Der Moderator hat ohne Einblick in den Inhalt entschieden, nur anhand der Verkehrsdaten (Absender, Zahl und Domains der Empfänger, " +
			"Größe, Zeit) und des Ergebnisses der automatischen Prüfung."
	}
	if f.Note != "" {
		facts += " Anmerkung des Moderators: " + f.Note
	}
	return statement{
		title:     "Zurückgehaltene Nachricht abgelehnt",
		decision:  fmt.Sprintf("Ein Moderator hat %s abgelehnt. Sie wird nicht verschickt.", message(lang, f)),
		scope:     "Nur diese eine Nachricht. Dein Konto und dein Versand sind dadurch nicht gesperrt; abgelehnte Nachrichten zählen aber zu den Sperren, nach denen der Versand automatisch gesperrt wird.",
		duration:  "Endgültig für diese Nachricht.",
		facts:     facts,
		automated: "Erkannt wurde die Nachricht automatisch; die Entscheidung, sie abzulehnen, hat ein Mensch getroffen.",
		section:   terms.SectionAbuse,
	}
}

// heldExpired: nobody released the held message within ExpiredDays; it
// was rejected automatically, without a look at its content.
func heldExpired(lang, why string, f Facts) statement {
	if lang == "en" {
		facts := "Our automated check of outgoing mail held the message"
		if why != "" {
			facts += " (" + why + ")"
		}
		facts += fmt.Sprintf(". Held messages wait at most %d days for a decision; nobody released this one in that time.", f.ExpiredDays)
		return statement{
			title:     "Held message not sent",
			decision:  fmt.Sprintf("We did not send %s. It was deleted unsent.", message(lang, f)),
			scope:     "This one message. Your account and your sending are not suspended by it.",
			duration:  "Final for this message. You may send it again; it will be checked again.",
			facts:     facts,
			automated: "The message was detected by automated means, and it was rejected automatically when the waiting time ended. Nobody looked at its content.",
			section:   terms.SectionAbuse,
		}
	}
	facts := "Unsere automatische Prüfung ausgehender E-Mails hat die Nachricht zurückgehalten"
	if why != "" {
		facts += " (" + why + ")"
	}
	facts += fmt.Sprintf(". Zurückgehaltene Nachrichten warten höchstens %d Tage auf eine Entscheidung; diese wurde in der Zeit nicht freigegeben.", f.ExpiredDays)
	return statement{
		title:     "Zurückgehaltene Nachricht nicht verschickt",
		decision:  fmt.Sprintf("Wir haben %s nicht verschickt. Sie wurde unversendet gelöscht.", message(lang, f)),
		scope:     "Nur diese eine Nachricht. Dein Konto und dein Versand sind dadurch nicht gesperrt.",
		duration:  "Endgültig für diese Nachricht. Du kannst sie erneut senden; sie wird dann wieder geprüft.",
		facts:     facts,
		automated: "Erkannt wurde die Nachricht automatisch, und sie wurde automatisch abgelehnt, als die Wartezeit endete. Niemand hat ihren Inhalt angesehen.",
		section:   terms.SectionAbuse,
	}
}

func sendingSuspended(lang, ref string, f Facts) statement {
	if lang == "en" {
		return statement{
			title:    "Sending from your account is suspended",
			decision: "We suspended sending email from your account.",
			scope:    "Only sending (web app and mail apps). Signing in, receiving and reading mail keep working.",
			duration: "Until a moderator lifts the suspension; it does not end by itself.",
			facts: fmt.Sprintf("Within %d hours our automated check of outgoing mail held or rejected %d of your messages because they looked "+
				"like spam, phishing or malware. At this number of blocks in that time sending is suspended.", f.WindowHours, f.Blocks),
			automated: "This was detected by automated means, and the suspension itself was imposed automatically, without a person reviewing it first.",
			section:   terms.SectionAbuse,
		}
	}
	return statement{
		title:    "Versand aus deinem Konto gesperrt",
		decision: "Wir haben den Versand von E-Mails aus deinem Konto gesperrt.",
		scope:    "Nur das Senden (Web-App und Mail-Programme). Anmelden, Empfangen und Lesen funktionieren weiter.",
		duration: "Bis ein Moderator die Sperre aufhebt; sie endet nicht von selbst.",
		facts: fmt.Sprintf("Unsere automatische Prüfung ausgehender E-Mails hat innerhalb von %d Stunden %d deiner Nachrichten zurückgehalten "+
			"oder abgelehnt, weil sie nach Spam, Phishing oder Schadsoftware aussahen. Ab dieser Zahl in diesem Zeitraum wird der Versand gesperrt.",
			f.WindowHours, f.Blocks),
		automated: "Erkannt wurde das automatisch, und auch die Sperre selbst hat das System automatisch verhängt, ohne dass ein Mensch sie vorher geprüft hat.",
		section:   terms.SectionAbuse,
	}
}

func aliasBlocked(lang, ref string, f Facts) statement {
	if lang == "en" {
		facts := fmt.Sprintf("Within %d hours our automated check of outgoing mail held or rejected %d messages sent from this alias "+
			"because they looked like spam, phishing or malware.", f.WindowHours, f.Blocks)
		if f.Cause == CauseBounces {
			facts = "Within 24 hours too many of the messages sent from this alias could not be delivered, which points to bought or outdated address lists."
		}
		return statement{
			title:     "Alias blocked for sending",
			decision:  fmt.Sprintf("We blocked sending from your alias %s.", f.Alias),
			scope:     "Only sending with this alias as the sender. Mail to the alias still reaches you; your account and your other addresses are not affected.",
			duration:  "Indefinite; the block does not end by itself.",
			facts:     facts,
			automated: "This was detected by automated means, and the block itself was imposed automatically, without a person reviewing it first.",
			section:   terms.SectionAbuse,
		}
	}
	facts := fmt.Sprintf("Unsere automatische Prüfung ausgehender E-Mails hat innerhalb von %d Stunden %d Nachrichten von diesem Alias "+
		"zurückgehalten oder abgelehnt, weil sie nach Spam, Phishing oder Schadsoftware aussahen.", f.WindowHours, f.Blocks)
	if f.Cause == CauseBounces {
		facts = "Innerhalb von 24 Stunden war ein zu großer Teil der Nachrichten von diesem Alias unzustellbar; das deutet auf gekaufte oder veraltete Adresslisten hin."
	}
	return statement{
		title:     "Alias für den Versand gesperrt",
		decision:  fmt.Sprintf("Wir haben den Versand über deinen Alias %s gesperrt.", f.Alias),
		scope:     "Nur das Senden mit diesem Alias als Absender. E-Mails an den Alias kommen weiter bei dir an; dein Konto und deine anderen Adressen sind nicht betroffen.",
		duration:  "Unbefristet; die Sperre endet nicht von selbst.",
		facts:     facts,
		automated: "Erkannt wurde das automatisch, und auch die Sperre selbst hat das System automatisch verhängt, ohne dass ein Mensch sie vorher geprüft hat.",
		section:   terms.SectionAbuse,
	}
}

func accountSuspended(lang, ref string, f Facts) statement {
	if lang == "en" {
		facts := "A moderator found that the account breaks our terms of use."
		if f.Note != "" {
			facts = "The moderator's reason: " + f.Note
		}
		auto := "The decision was made by a person on our team; it was not an automated decision."
		if f.AutomatedDetection {
			auto = "Automated checks helped to detect it; the decision was made by a person on our team."
		}
		return statement{
			title:     "Your account is suspended",
			decision:  fmt.Sprintf("A moderator suspended your account %s.", f.Email),
			scope:     "You cannot sign in or send mail; every session was ended. Your stored data is not deleted by the suspension.",
			duration:  "Until a moderator lifts the suspension.",
			facts:     facts,
			automated: auto,
			section:   terms.SectionSuspension,
		}
	}
	facts := "Ein Moderator hat festgestellt, dass das Konto gegen unsere Nutzungsbedingungen verstößt."
	if f.Note != "" {
		facts = "Begründung des Moderators: " + f.Note
	}
	auto := "Die Entscheidung hat ein Mensch aus unserem Team getroffen; eine automatisierte Entscheidung lag nicht vor."
	if f.AutomatedDetection {
		auto = "Automatische Prüfungen haben zur Erkennung beigetragen; entschieden hat ein Mensch aus unserem Team."
	}
	return statement{
		title:     "Dein Konto wurde gesperrt",
		decision:  fmt.Sprintf("Ein Moderator hat dein Konto %s gesperrt.", f.Email),
		scope:     "Du kannst dich nicht anmelden und keine E-Mails senden; alle Sitzungen wurden beendet. Deine gespeicherten Daten werden durch die Sperre nicht gelöscht.",
		duration:  "Bis ein Moderator die Sperre aufhebt.",
		facts:     facts,
		automated: auto,
		section:   terms.SectionSuspension,
	}
}

// renderPlanEnding tells that a time-limited Business plan (the trial, a
// referral month) ends soon and what happens then: the account's own
// plan's limits again, nothing deleted (docs/BILLING.md "Plan grants").
func renderPlanEnding(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		what, title := "Your 14-day Business trial", "Your Business trial ends soon"
		if f.Grant == "referral" {
			what, title = "Your free month of Business (referral)", "Your free month of Business ends soon"
		}
		fmt.Fprintf(&b, "%s ends on %s.\n\n", what, fmtTime(f.Deadline, lang))
		b.WriteString("After that, the limits of your own plan apply again. Nothing is deleted: if you use more storage than your plan includes, " +
			"no new mail can be received until there is room again; domains, mailboxes, aliases and booking pages beyond the limits stay, " +
			"but no new ones can be added. Your sending limits do not change.\n\n")
		b.WriteString("To keep Business, book it under Settings > Plan & billing: {base}/settings/plan\n\n")
		fmt.Fprintf(&b, "Notice %s\n-- Uplance Mail\n", ref)
		return title, b.String()
	}
	what, title := "Deine 14-tägige Business-Testphase", "Deine Business-Testphase endet bald"
	if f.Grant == "referral" {
		what, title = "Dein geschenkter Business-Monat (Empfehlung)", "Dein geschenkter Business-Monat endet bald"
	}
	fmt.Fprintf(&b, "%s endet am %s.\n\n", what, fmtTime(f.Deadline, lang))
	b.WriteString("Danach gelten wieder die Limits deines eigenen Plans. Es wird nichts gelöscht: Belegst du mehr Speicher, als dein Plan enthält, " +
		"können bis zur Freigabe von Speicher keine neuen Nachrichten empfangen werden; Domains, Postfächer, Aliasse und Buchungsseiten über " +
		"den Limits bleiben, neue kannst du aber nicht anlegen. Deine Versandlimits ändern sich nicht.\n\n")
	b.WriteString("Business behalten: buche es unter Einstellungen > Plan & Abrechnung: {base}/settings/plan\n\n")
	fmt.Fprintf(&b, "Mitteilung %s\n-- Uplance Mail\n", ref)
	return title, b.String()
}

// renderDomainBlocklisted tells the owner of a domain that it is on a
// public blocklist, what that means for their mail and how to get it
// removed. It is information: we restrict nothing because of it.
func renderDomainBlocklisted(lang, ref string, f Facts) (string, string) {
	var b strings.Builder
	if lang == "en" {
		title := fmt.Sprintf("Your domain %s is on a spam blocklist", f.Domain)
		fmt.Fprintf(&b, "Our hourly check found your domain %s on %s:\n\n", f.Domain, listsPhrase(lang, len(f.Listings)))
		for _, l := range f.Listings {
			fmt.Fprintf(&b, "- %s", l.Zone)
			if l.Meaning != "" {
				fmt.Fprintf(&b, " (%s)", l.Meaning)
			}
			if l.DelistURL != "" {
				fmt.Fprintf(&b, "\n  Check and request removal: %s", l.DelistURL)
			}
			b.WriteString("\n")
		}
		b.WriteString("\nWhat this means: many mail servers and spam filters use these lists. Mail sent from this domain, " +
			"or mail that links to it, may be rejected or end up in spam at other providers. Your account and your mailboxes keep working; " +
			"we do not restrict anything because of this.\n\n")
		b.WriteString("How to get the domain off the list:\n\n" +
			"1. Find the cause first. Common ones: a hacked website on this domain (injected spam or phishing pages, redirects), " +
			"a mailbox or app password that someone else uses to send spam, a newsletter or other service that sends in the domain's name, " +
			"or spam elsewhere that links to the domain.\n" +
			"2. Fix it: clean or update the website, change the passwords of the domain's mailboxes, delete app passwords you do not recognise " +
			"({base}/settings/security), and stop services that send in the domain's name without your knowledge.\n" +
			"3. Then ask for removal on the page of each list above. For the Spamhaus DBL: open the link and follow the steps; " +
			"listings often end by themselves within a few days once the cause is gone. Asking before the cause is fixed usually leads to a new listing.\n" +
			"4. Check that the domain's SPF, DKIM and DMARC records are correct: {base}/domains\n\n")
		b.WriteString("If you need help, reply to this message.\n\n")
		fmt.Fprintf(&b, "Notice %s\n-- Uplance Mail\n", ref)
		return title, b.String()
	}
	title := fmt.Sprintf("Deine Domain %s steht auf einer Spam-Sperrliste", f.Domain)
	fmt.Fprintf(&b, "Unsere stündliche Prüfung hat deine Domain %s auf %s gefunden:\n\n", f.Domain, listsPhrase(lang, len(f.Listings)))
	for _, l := range f.Listings {
		fmt.Fprintf(&b, "- %s", l.Zone)
		if l.Meaning != "" {
			fmt.Fprintf(&b, " (%s)", l.Meaning)
		}
		if l.DelistURL != "" {
			fmt.Fprintf(&b, "\n  Prüfen und Entfernung beantragen: %s", l.DelistURL)
		}
		b.WriteString("\n")
	}
	b.WriteString("\nWas das bedeutet: Viele Mailserver und Spamfilter nutzen diese Listen. Mails, die von dieser Domain kommen " +
		"oder auf sie verlinken, können bei anderen Anbietern abgelehnt werden oder im Spam landen. Dein Konto und deine Postfächer " +
		"funktionieren weiter; wir schränken deswegen nichts ein.\n\n")
	b.WriteString("So kommt die Domain wieder von der Liste:\n\n" +
		"1. Zuerst die Ursache finden. Häufig sind: eine gehackte Website auf dieser Domain (eingeschleuste Spam- oder Phishing-Seiten, " +
		"Weiterleitungen), ein Postfach oder App-Passwort, mit dem jemand anderes Spam verschickt, ein Newsletter- oder anderer Dienst, " +
		"der im Namen der Domain sendet, oder Spam anderswo, der auf die Domain verlinkt.\n" +
		"2. Die Ursache beheben: Website bereinigen oder aktualisieren, die Passwörter der Postfächer dieser Domain ändern, " +
		"unbekannte App-Passwörter löschen ({base}/settings/security) und Dienste stoppen, die ohne dein Wissen im Namen der Domain senden.\n" +
		"3. Danach auf der Seite jeder oben genannten Liste die Entfernung beantragen. Für die Spamhaus DBL: Link öffnen " +
		"und den Schritten folgen; oft endet der Eintrag nach einigen Tagen von selbst, sobald die Ursache weg ist. Wer die Entfernung " +
		"beantragt, bevor die Ursache behoben ist, landet meist bald wieder auf der Liste.\n" +
		"4. Prüfen, ob SPF, DKIM und DMARC der Domain stimmen: {base}/domains\n\n")
	b.WriteString("Wenn du Hilfe brauchst, antworte einfach auf diese Nachricht.\n\n")
	fmt.Fprintf(&b, "Mitteilung %s\n-- Uplance Mail\n", ref)
	return title, b.String()
}

func listsPhrase(lang string, n int) string {
	if lang == "en" {
		if n == 1 {
			return "a public spam blocklist"
		}
		return fmt.Sprintf("%d public spam blocklists", n)
	}
	if n == 1 {
		return "einer öffentlichen Spam-Sperrliste"
	}
	return fmt.Sprintf("%d öffentlichen Spam-Sperrlisten", n)
}
