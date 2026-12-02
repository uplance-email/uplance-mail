// The product's name and words, in one place. Everything visible reads from
// here: the front page, the auth pages, page titles, and (through vite.config.ts)
// index.html's <title> and description.

export const BRAND = "Uplance Mail";
export const TAGLINE = "Email on your own domain.";
export const DESCRIPTION = "Webmail, custom domains and an admin panel. No ads, no tracking.";

// Where users get the source code of the running server (AGPL-3.0, section 13).
// A modified server must point this at its own modified source.
export const SOURCE_URL = "https://github.com/uplance-email/uplance-mail";

/** The source of a given release: its tag for a release version (v1.2.3), else the repository. */
export function sourceURL(version?: string): string {
  return version && /^v\d+\.\d+\.\d+$/.test(version) ? `${SOURCE_URL}/tree/${version}` : SOURCE_URL;
}
