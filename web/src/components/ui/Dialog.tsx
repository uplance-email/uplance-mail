import { useEffect, useRef, type ReactNode } from "react";
import { cx } from "@/lib/cx";

/** The field a dialog starts on. */
const FIRST_FIELD = 'input:not([type="hidden"]):not([disabled]):not([readonly]), textarea:not([disabled]):not([readonly]), select:not([disabled])';

/**
 * showModal() runs after React has focused an autoFocus field, and moves focus
 * to the dialog's first focusable area, which can be a scrollable form. So
 * after opening, focus goes (back) to [data-autofocus] or [autofocus], else to
 * the first field. A dialog without fields keeps the browser's choice.
 */
function focusFirst(d: HTMLDialogElement, autoFocused: HTMLElement | null) {
  const visible = (el: HTMLElement) => el.getClientRects().length > 0;
  const marked = d.querySelector<HTMLElement>("[data-autofocus], [autofocus]");
  const field = (marked && visible(marked) ? marked : null) ?? autoFocused
    ?? [...d.querySelectorAll<HTMLElement>(FIRST_FIELD)].find(visible);
  field?.focus({ preventScroll: true });
  // Open at the top (the title shows); scroll only if the field is out of view.
  d.scrollTop = 0;
  if (field) {
    const f = field.getBoundingClientRect(), box = d.getBoundingClientRect();
    if (f.bottom > box.bottom || f.top < box.top) field.scrollIntoView({ block: "nearest" });
  }
}

/**
 * A modal on the native <dialog> (Drop's .dialog): Esc and the backdrop's
 * focus trap come free. Controlled by open; onClose runs on Esc too.
 */
export function Dialog({ open, onClose, title, children, actions, className, dismissable = true }: {
  open: boolean;
  onClose: () => void;
  /** false: Esc does not close it (something shown once must be acknowledged). */
  dismissable?: boolean;
  title?: ReactNode;
  children?: ReactNode;
  /** Buttons, stacked full width as in Drop (put Cancel first). */
  actions?: ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      // React has already run autoFocus (it sets no attribute): remember it.
      const focused = document.activeElement;
      d.showModal();
      focusFirst(d, focused instanceof HTMLElement && focused !== d && d.contains(focused) ? focused : null);
    } else if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} className={cx("dialog", className)} onClose={() => open && onClose()}
      onCancel={e => { if (!dismissable) e.preventDefault(); }}>
      {title && <h2>{title}</h2>}
      {typeof children === "string" ? <p>{children}</p> : children}
      {actions && <div className="btn-row">{actions}</div>}
    </dialog>
  );
}
