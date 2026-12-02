import type { ComponentProps, ReactNode } from "react";
import { Field, Meter, PasswordInput } from "@/components/ui";
import { MIN_PASSWORD_LENGTH, type PasswordProblem } from "@/lib/passwordPolicy";
import { useT } from "./i18n";

// A new account password (sign-up, reset, change, and the admin and domain
// owner forms): the field, one line under it that says what is wrong, and a
// strength meter. The rule itself is lib/passwordPolicy.ts (checkPassword);
// the form runs it, because it also blocks submitting while there is a
// problem. Not for /s/ message passwords, app passwords or current passwords.

/** A rough 1–4 score for a password the policy accepts: length first, then variety. 0 while it refuses it. */
export function passwordScore(pw: string, problem: PasswordProblem | null): number {
  if (!pw || problem) return 0;
  const n = [...pw].length;
  let s = n >= 16 ? 3 : n >= 12 ? 2 : 1;
  const classes = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{L}\p{Nd}]/u].filter(r => r.test(pw)).length;
  if (classes >= 3) s += 1;
  if (n >= 20) s += 1;
  return Math.min(4, s);
}

const LABELS = ["strength.1", "strength.2", "strength.3", "strength.4"] as const;

/** The meter under a new-password field. Hidden until something is typed. */
export function PasswordStrength({ password, problem, min = MIN_PASSWORD_LENGTH }: { password: string; problem: PasswordProblem | null; min?: number }) {
  const t = useT();
  if (!password) return null;
  const score = passwordScore(password, problem);
  if (problem === "too_short") {
    // Fills amber up to a quarter while the minimum comes closer.
    const v = Math.max(4, Math.round((25 * [...password].length) / min));
    return <Meter value={v} warnAt={0} fullAt={101} label={t("strength.label")} detail={t("strength.short")} />;
  }
  if (problem) return <Meter value={8} warnAt={101} fullAt={0} label={t("strength.label")} detail={t("strength.unsafe")} />;
  // A fuller bar is better here, so switch off the meter's "almost full" colours.
  return <Meter value={score * 25} warnAt={101} fullAt={101} label={t("strength.label")} detail={t(LABELS[score - 1])} />;
}

const PROBLEM = {
  too_long: "pw.too_long",
  common: "pw.common",
  sequence: "pw.sequence",
  repeated: "pw.repeated",
} as const satisfies Record<Exclude<PasswordProblem, "too_short" | "personal">, string>;

/**
 * The input for a new password, the line under it and the meter.
 * problem: checkPassword's answer for value (the form computes it).
 * error: the server's refusal, shown first. hint: the line while all is well
 * (default: the minimum and a passphrase tip). other: the password is for
 * someone else's account (admin, domain owner), which changes one wording.
 */
export function NewPasswordField({ label, value, onChange, problem, min = MIN_PASSWORD_LENGTH, hint, error, other, ...input }:
  Omit<ComponentProps<"input">, "type" | "value" | "onChange"> & {
    label: ReactNode; value: string; onChange: (value: string) => void; problem: PasswordProblem | null;
    min?: number; hint?: ReactNode; error?: ReactNode; other?: boolean;
  }) {
  const t = useT();
  const shown = value ? problem : null;
  let line: ReactNode = hint ?? t("pw.hint", { min });
  if (error) {
    line = <span style={{ color: "var(--danger-text)" }}>{error}</span>;
  } else if (shown === "too_short") {
    line = <span style={{ color: "var(--warning)" }}>{t("pw.too_short", { min })}</span>;
  } else if (shown) {
    const text = shown === "personal" ? t(other ? "pw.personalOther" : "pw.personal") : t(PROBLEM[shown]);
    line = <span style={{ color: "var(--danger-text)" }}>{text}</span>;
  }
  return (
    <>
      <Field label={label} hint={line}>
        <PasswordInput autoComplete="new-password" {...input} value={value} onChange={e => onChange(e.target.value)}
          aria-invalid={(!!error || (!!shown && shown !== "too_short")) || undefined} />
      </Field>
      <PasswordStrength password={value} problem={problem} min={min} />
    </>
  );
}
