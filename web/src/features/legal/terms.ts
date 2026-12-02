// Facts about the terms of use that the rest of the app relies on; mirrors
// internal/legal/terms/terms.go (web/scripts/mail-check.mjs keeps the two
// equal). No imports: the sign-up page, the pricing pages and the checks
// read it directly.

/** Version of the terms of use; the terms page shows it, a sign-up sends it (stored as proof of acceptance). */
export const TERMS_VERSION = "2026-12-02.1";

/**
 * Sections of the terms that our decisions cite (statements of reasons, DSA
 * Art. 17(3)(e)). The terms page carries each as an anchor id, so
 * /nutzungsbedingungen#missbrauch lands on the clause.
 */
export const TERMS_SECTIONS = {
  /** No spam, malware, phishing or unsolicited mass mail; the scan of outgoing mail, holds, sending limits. */
  abuse: "missbrauch",
  /** When and how an account is restricted or suspended. */
  suspension: "sperrung",
  /** No illegal content; notices of illegal content. */
  illegal: "rechtswidrige-inhalte",
  /** Complaints about our decisions (Einspruch). */
  redress: "einspruch",
} as const;

/** Minimum age for an account (sign-up checkbox, terms). */
export const MINIMUM_AGE = 16;

/**
 * TKG § 71 Abs. 4 notice: shown before sign-up and before a purchase
 * (the pricing/checkout pages reuse it).
 */
export const TKG_NOTICE = {
  de: "Hinweis nach § 71 Abs. 4 TKG: Wir sind ein Kleinstunternehmen und bieten ausschließlich nummernunabhängige interpersonelle Telekommunikationsdienste an; die §§ 52 bis 67 TKG gelten für Verträge mit uns daher nicht.",
  en: "Notice under § 71(4) TKG (German Telecommunications Act): we are a micro-enterprise and offer only number-independent interpersonal communications services; §§ 52 to 67 TKG therefore do not apply to contracts with us.",
} as const;
