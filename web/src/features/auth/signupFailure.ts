// What the sign-up page shows when POST /api/auth/signup (or anything in
// signUp() before it) fails. Found after the move to uplance.email: a refused
// sign-up looked like being "sent back to the form". The page put the error
// at the top of a form taller than a laptop screen, while the user sat at the
// button at the bottom; the step line went away and Turnstile started over.
// So every failure now ends in a message next to the button, and messages for
// fields the form does not show (anything but FORM_FIELDS) go there too.
// No imports: web/scripts/mail-check.mjs runs this in Node.

/** The fields the sign-up form shows a server message under. */
export const FORM_FIELDS = ["localPart", "domain", "password", "recoveryEmail", "acceptTerms"] as const;

/** The message next to the submit button: a key of features/auth/i18n.ts, or text to show as is. */
export type SignupAlert =
  | { key: "signup.checkFields" }
  | { key: "signup.rateLimited" }
  | { key: "signup.rejected"; detail: string }
  | { text: string };

export type SignupFailure = {
  /** Server messages to show under their fields (only FORM_FIELDS). */
  fields: Record<string, string>;
  /** The address is taken: the live check should say so too. */
  taken: boolean;
  /** Always set: a failed sign-up never ends without a message where the user is. */
  alert: SignupAlert;
};

type ApiErrorLike = { code: string; message?: string; fields?: Record<string, string> };

function apiError(e: unknown): ApiErrorLike | null {
  if (typeof e !== "object" || e === null || !("code" in e)) return null;
  const code = (e as { code: unknown }).code;
  return typeof code === "string" ? (e as ApiErrorLike) : null;
}

const shown = new Set<string>(FORM_FIELDS);

/**
 * Sorts a failed sign-up into field messages and the message next to the
 * button. errorText is the app's errorMessage (the user's language for
 * known codes); it is used for every failure that is not a validation one.
 */
export function signupFailure(err: unknown, errorText: (e: unknown) => string): SignupFailure {
  const e = apiError(err);
  if (e?.code === "address_taken") {
    return { fields: { localPart: e.message || "" }, taken: true, alert: { key: "signup.checkFields" } };
  }
  if (e?.code === "rate_limited") return { fields: {}, taken: false, alert: { key: "signup.rateLimited" } };
  if (e?.code !== "validation_failed") return { fields: {}, taken: false, alert: { text: errorText(err) } };

  const fields: Record<string, string> = {};
  const other: string[] = [];
  for (const [name, msg] of Object.entries(e.fields ?? {})) {
    if (shown.has(name)) fields[name] = msg;
    else other.push(msg || name);
  }
  if (other.length > 0 || Object.keys(fields).length === 0) {
    const detail = other.join(" ").trim() || e.message || e.code;
    return { fields, taken: false, alert: { key: "signup.rejected", detail } };
  }
  return { fields, taken: false, alert: { key: "signup.checkFields" } };
}
