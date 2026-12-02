// The invite code of an opened /r/<code> link (internal/referral), kept for
// the sign-up only: sessionStorage of this tab, first party, no cookie and
// nothing sent anywhere before the sign-up itself. Codes of accounts used on
// this device (localStorage, written by /settings/invite) are dropped, so a
// person does not invite themselves by accident.

const SESSION_KEY = "um_referral_code";
const OWN_KEY = "um_own_referral_codes";
const MAX_OWN = 5;

/** The code as the server stores it ("" when it cannot be one). */
export function normalizeCode(raw: string): string {
  const c = raw.trim().toUpperCase().replace(/[-\s]/g, "");
  return /^[23456789ABCDEFGHJKMNPQRSTWXYZ]{8}$/.test(c) ? c : "";
}

function ownCodes(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(OWN_KEY) ?? "[]") as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** Remembers a code of an account signed in on this device. */
export function rememberOwnCode(code: string) {
  const c = normalizeCode(code);
  if (!c) return;
  try {
    const list = [c, ...ownCodes().filter(x => x !== c)].slice(0, MAX_OWN);
    localStorage.setItem(OWN_KEY, JSON.stringify(list));
  } catch { /* storage blocked: nothing to remember */ }
}

/** Keeps the code of an opened invite link for the sign-up. */
export function keepReferralCode(raw: string) {
  const c = normalizeCode(raw);
  if (!c || ownCodes().includes(c)) return;
  try { sessionStorage.setItem(SESSION_KEY, c); } catch { /* storage blocked */ }
}

/** The kept code, "" = none. */
export function referralCode(): string {
  try { return normalizeCode(sessionStorage.getItem(SESSION_KEY) ?? ""); } catch { return ""; }
}

/** Forgets the kept code (after the sign-up, or when it is not valid). */
export function dropReferralCode() {
  try { sessionStorage.removeItem(SESSION_KEY); } catch { /* storage blocked */ }
}
