// Package terms holds the facts about the terms of use (Nutzungsbedingungen)
// that code outside the legal pages relies on: the version a sign-up
// accepts, the sections that decisions about an account cite (statements of
// reasons, DSA Art. 17(3)(e)) and the TKG notice shown before a contract.
// It has no dependencies, so any package may import it without linking the
// legal module (its routes) into its tests.
//
// The web app keeps the same values in web/src/features/legal/terms.ts
// (checked by web/scripts/mail-check.mjs): the terms page shows Version and
// carries every Section as an anchor (id) so the links in the notices land
// on the clause.
package terms

// Version is the version of the terms of use. Change it with every change
// of the terms' content: new sign-ups store the version they accepted
// (core migration 0014, store.Tx.RecordTermsAcceptance).
const Version = "2026-12-02.1"

// Sections of the terms that decisions cite. The value is the anchor on the
// terms page: /nutzungsbedingungen#<id> (German) and /terms#<id> (English).
const (
	// SectionAbuse: no spam, malware, phishing or mass mail without
	// consent; the automated scan of outgoing mail, holds and sending limits.
	SectionAbuse = "missbrauch"
	// SectionSuspension: when and how we restrict or suspend an account.
	SectionSuspension = "sperrung"
	// SectionIllegal: no illegal content; notices of illegal content.
	SectionIllegal = "rechtswidrige-inhalte"
	// SectionRedress: complaints about our decisions (Einspruch).
	SectionRedress = "einspruch"
)

// TermsPath is the terms page in lang ("en" or German).
func TermsPath(lang string) string {
	if lang == "en" {
		return "/terms"
	}
	return "/nutzungsbedingungen"
}

// SectionURL is the link to section id of the terms on base (the public
// origin without a trailing slash).
func SectionURL(base, lang, id string) string {
	return base + TermsPath(lang) + "#" + id
}

// TKG § 71 Abs. 4: a micro-enterprise offering only number-independent
// interpersonal communications services must tell consumers before the
// contract that §§ 52-67 TKG do not apply. Shown at sign-up and before a
// purchase (web: TKG_NOTICE in web/src/features/legal/terms.ts).
const (
	TKGNoticeDE = "Hinweis nach § 71 Abs. 4 TKG: Wir sind ein Kleinstunternehmen und bieten ausschließlich nummernunabhängige " +
		"interpersonelle Telekommunikationsdienste an; die §§ 52 bis 67 TKG gelten für Verträge mit uns daher nicht."
	TKGNoticeEN = "Notice under § 71(4) TKG (German Telecommunications Act): we are a micro-enterprise and offer only " +
		"number-independent interpersonal communications services; §§ 52 to 67 TKG therefore do not apply to contracts with us."
)

// MinimumAge is the minimum age for an account (the sign-up checkbox).
const MinimumAge = 16
