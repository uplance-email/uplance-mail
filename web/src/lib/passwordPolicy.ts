// The password policy for new passwords: the same rules and problem codes
// as internal/auth/passwordpolicy.go. With sign-in v2 only the browser ever
// sees the password, so this is where the rule is kept for v2 accounts;
// the server applies the Go twin wherever it sees one (v1, admin and domain
// resets, the CLI). web/scripts/mail-check.mjs checks the shared case table.
// No composition rules (NIST SP 800-63B): length, no common passwords, no
// keyboard or alphabet runs, no repeats, nothing of the account itself.

import { COMMON_PASSWORDS } from "./commonPasswords.ts";

/** The server's minimum (the sign-up config sends it as minPasswordLength). */
export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_BYTES = 1024;

export type PasswordProblem = "too_short" | "too_long" | "common" | "sequence" | "repeated" | "personal";

const BASE_SEQUENCES = [
  "01234567890", "abcdefghijklmnopqrstuvwxyz",
  "qwertyuiopasdfghjklzxcvbnm", "qwertzuiopasdfghjklyxcvbnm", "azertyuiopqsdfghjklmwxcvbn",
  "1q2w3e4r5t6y7u8i9o0p", "1q2w3e4r5t6z7u8i9o0p", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
  "1qay2wsx3edc4rfv5tgb6zhn7ujm8ik9ol0p", "qazwsxedcrfvtgbyhnujmikolp", "!@#$%^&*()_+", "!\"§$%&/()=?",
];
const SEQUENCES = [...BASE_SEQUENCES, ...BASE_SEQUENCES.map(s => [...s].reverse().join(""))];

const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
const leet = (s: string) => [...s].map(c => LEET[c] ?? c).join("");
const trimEnds = (s: string) => s.replace(/^[^\p{L}]+|[^\p{L}]+$/gu, "");

/** Fewer than 4 different characters, or a unit of up to 4 repeated over the whole password. */
function repeats(s: string): boolean {
  const r = [...s];
  if (new Set(r).size < 4) return true;
  for (let k = 1; k <= 4 && k < r.length; k++) {
    if (r.every((c, i) => c === r[i % k])) return true;
  }
  return false;
}

/**
 * The first problem with a new password, or null when it is fine. avoid are
 * the account's own words (address, account number, name); of an address
 * only the part before the @ counts, and parts shorter than 4 characters are
 * ignored. min: the server's minimum, if known.
 */
export function checkPassword(pw: string, avoid: string[] = [], min = MIN_PASSWORD_LENGTH): PasswordProblem | null {
  if (new TextEncoder().encode(pw).length > MAX_PASSWORD_BYTES) return "too_long";
  if ([...pw].length < min) return "too_short";
  const lower = pw.toLowerCase();
  for (const c of [lower, leet(lower), trimEnds(lower), leet(trimEnds(lower))]) {
    if (COMMON_PASSWORDS.has(c)) return "common";
  }
  if (SEQUENCES.some(s => s.includes(lower))) return "sequence";
  if (repeats(lower)) return "repeated";
  for (let a of avoid) {
    // Of an address only the part before the @ counts: the domain is everyone's.
    const at = a.lastIndexOf("@");
    if (at >= 0) a = a.slice(0, at);
    for (const part of a.toLowerCase().split(/[^\p{L}\p{Nd}]+/u)) {
      if ([...part].length >= 4 && lower.includes(part)) return "personal";
    }
  }
  return null;
}
