import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useT } from "@/i18n";

export type ConfirmOptions = {
  title: string;
  body?: ReactNode;
  /** The OK button's words: t("action.delete"), "Sign out". Default t("action.confirm"). */
  ok?: string;
  cancel?: string;
  /** Red OK button (default). false gives the primary one, for safe actions. */
  danger?: boolean;
};
export type ConfirmFn = (o: ConfirmOptions) => Promise<boolean>;

const Ctx = createContext<ConfirmFn | null>(null);

/**
 * Drop's "Are you sure?" dialog. One <dialog> for the app; the promise
 * settles once: true on OK, false on Cancel or Esc. Cancel has the focus.
 */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const resolver = useRef<((v: boolean) => void) | null>(null);
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);

  const settle = (v: boolean) => {
    resolver.current?.(v);
    resolver.current = null;
    ref.current?.close();
  };

  const confirm = useCallback<ConfirmFn>(o => {
    resolver.current?.(false); // a second question cancels the first
    setOpts(o);
    return new Promise<boolean>(res => { resolver.current = res; });
  }, []);

  useEffect(() => {
    const d = ref.current;
    if (opts && d && !d.open) {
      d.showModal();
      cancelRef.current?.focus();
    }
  }, [opts]);

  const t = useT();
  const danger = opts?.danger ?? true;
  return (
    <Ctx.Provider value={confirm}>
      {children}
      <dialog ref={ref} className="dialog" onClose={() => { resolver.current?.(false); resolver.current = null; }}>
        <h2>{opts?.title ?? t("confirm.title")}</h2>
        <p>{opts?.body}</p>
        <div className="btn-row">
          <button ref={cancelRef} type="button" className="btn btn-ghost" onClick={() => settle(false)}>{opts?.cancel ?? t("action.cancel")}</button>
          <button type="button" className={"btn " + (danger ? "btn-danger" : "btn-primary")} onClick={() => settle(true)}>{opts?.ok ?? t("action.confirm")}</button>
        </div>
      </dialog>
    </Ctx.Provider>
  );
}

export function useConfirm(): ConfirmFn {
  const c = useContext(Ctx);
  if (!c) throw new Error("useConfirm needs <ConfirmProvider>");
  return c;
}
