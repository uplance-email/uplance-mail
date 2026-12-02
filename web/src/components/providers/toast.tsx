import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { errorMessage } from "@/api/client";
import { Icon } from "@/components/ui/Icon";
import { useT } from "@/i18n";

export type ToastKind = "ok" | "error";
type Item = { id: number; msg: ReactNode; kind: ToastKind; leaving: boolean };

/** toast("Saved.") · toast("Could not send.", "error") · toast.error(err) */
export type ToastFn = ((msg: ReactNode, kind?: ToastKind) => void) & { error: (e: unknown) => void };

const Ctx = createContext<ToastFn | null>(null);

/** Drop's toasts: bottom right, a tick or an alert, gone after 4.5 s (errors 9 s). */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Item[]>([]);
  const next = useRef(0);

  const close = useCallback((id: number) => {
    setItems(xs => xs.map(t => (t.id === id ? { ...t, leaving: true } : t)));
    setTimeout(() => setItems(xs => xs.filter(t => t.id !== id)), 200);
  }, []);

  const toast = useMemo(() => {
    const fn = ((msg: ReactNode, kind: ToastKind = "ok") => {
      const id = ++next.current;
      setItems(xs => [...xs, { id, msg, kind, leaving: false }]);
      setTimeout(() => close(id), kind === "error" ? 9000 : 4500);
    }) as ToastFn;
    // A sentence already in the user's language is shown as it is
    // (errorMessage would turn a plain string into "Something went wrong.").
    fn.error = e => fn(typeof e === "string" ? e : errorMessage(e), "error");
    return fn;
  }, [close]);
  const tr = useT();

  return (
    <Ctx.Provider value={toast}>
      {children}
      <div className="toasts" aria-live="polite">
        {items.map(t => (
          <div key={t.id} className={"toast" + (t.kind === "error" ? " toast-error" : "") + (t.leaving ? " is-leaving" : "")} role={t.kind === "error" ? "alert" : "status"}>
            <Icon name={t.kind === "error" ? "alert" : "circle-check"} />
            <div className="toast-body"><span>{t.msg}</span></div>
            <button type="button" className="toast-close" aria-label={tr("toast.dismiss")} onClick={() => close(t.id)}><Icon name="x" /></button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast(): ToastFn {
  const c = useContext(Ctx);
  if (!c) throw new Error("useToast needs <ToastProvider>");
  return c;
}
