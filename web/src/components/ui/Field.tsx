import { useLayoutEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { useT } from "@/i18n";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";

/**
 * A labelled control: a small sentence-case label, the control, a hint under it.
 * Inside .field Drop styles bare input/select/textarea, so children can be plain elements too.
 */
export function Field({ label, hint, labelAside, className, children }: {
  label: ReactNode; hint?: ReactNode; labelAside?: ReactNode; className?: string; children: ReactNode;
}) {
  return (
    <label className={cx("field", className)}>
      <span className="label">{label}{labelAside}</span>
      {children}
      {hint && <small className="hint">{hint}</small>}
    </label>
  );
}

/** Text input (Drop's .input). code: the big mono one-time-code style. */
export function Input({ className, code, ...rest }: ComponentProps<"input"> & { code?: boolean }) {
  return <input className={cx("input", code && "code-input", className)} {...rest} />;
}

/** A multi-line input. autoGrow: as tall as its text, so it never scrolls inside the page (phones). */
export function Textarea({ className, autoGrow, ...rest }: ComponentProps<"textarea"> & { autoGrow?: boolean }) {
  const own = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = own.current;
    if (!autoGrow || !el) return;
    const fit = () => {
      el.style.height = "auto";
      el.style.height = `${el.scrollHeight + el.offsetHeight - el.clientHeight}px`;
    };
    fit();
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, [autoGrow, rest.value]);
  if (!autoGrow) return <textarea className={cx("input", className)} {...rest} />;
  return <textarea className={cx("input", "input-autogrow", className)} {...rest} ref={own} />;
}

export type SelectOption = { value: string; label: ReactNode; disabled?: boolean };

/** A native select with Drop's chevron. Pass options, or <option> children. */
export function Select({ className, options, children, ...rest }: ComponentProps<"select"> & { options?: SelectOption[] }) {
  return (
    <select className={cx("input", className)} {...rest}>
      {options?.map(o => <option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>)}
      {children}
    </select>
  );
}

/** A password input with a show/hide button inside it (.pw). */
export function PasswordInput({ className, ...rest }: Omit<ComponentProps<"input">, "type">) {
  const [shown, setShown] = useState(false);
  const t = useT();
  return (
    <span className={cx("pw", className)}>
      <input className="input" type={shown ? "text" : "password"} {...rest} />
      <button type="button" className="btn btn-ghost btn-sm btn-square" onClick={() => setShown(s => !s)} aria-label={shown ? t("ui.hidePassword") : t("ui.showPassword")} aria-pressed={shown}>
        <Icon name={shown ? "eye-off" : "eye"} />
      </button>
    </span>
  );
}

/** An on/off switch (input.toggle). With a label it becomes Drop's .switch-row. */
export function Switch({ label, description, className, ...rest }: Omit<ComponentProps<"input">, "type"> & { label?: ReactNode; description?: ReactNode }) {
  const input = <input type="checkbox" role="switch" className="toggle" {...rest} />;
  if (!label) return input;
  return (
    <label className={cx("switch-row", className)}>
      <span><b>{label}</b>{description && <small>{description}</small>}</span>
      {input}
    </label>
  );
}

/** A tick box (input.checkbox). With a label it becomes Drop's .check-line. */
export function Checkbox({ label, className, ...rest }: Omit<ComponentProps<"input">, "type"> & { label?: ReactNode }) {
  const input = <input type="checkbox" className="checkbox" {...rest} />;
  if (!label) return input;
  return <label className={cx("check-line", className)}>{input}<span>{label}</span></label>;
}

export type SegmentedOption<T extends string> = { value: T; label: ReactNode; icon?: IconName | IconAlias };

/** One-of-a-few as a pill of radio buttons (.segmented), like Drop's theme picker. */
export function Segmented<T extends string>({ name, value, options, onChange, label }: {
  name: string; value: T; options: SegmentedOption<T>[]; onChange: (v: T) => void; label?: string;
}) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map(o => (
        <label key={o.value}>
          <input type="radio" name={name} value={o.value} checked={o.value === value} onChange={() => onChange(o.value)} />
          <span>{o.icon && <Icon name={o.icon} />}{o.label}</span>
        </label>
      ))}
    </div>
  );
}

/** A row of inputs and a button on one line (.inline-form). */
export function InlineForm({ className, ...rest }: ComponentProps<"form">) {
  return <form className={cx("inline-form", className)} {...rest} />;
}
