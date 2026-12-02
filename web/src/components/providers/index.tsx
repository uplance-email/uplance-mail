import type { ReactNode } from "react";
import { ConfirmProvider } from "./confirm";
import { ToastProvider } from "./toast";

export { useToast, type ToastFn, type ToastKind } from "./toast";
export { useConfirm, type ConfirmFn, type ConfirmOptions } from "./confirm";

/**
 * Everything the app's pages may ask for: toasts, the confirm dialog. The
 * light or dark theme needs no provider: it is <html data-theme>, set by
 * index.html before the first paint and kept current by lib/theme.ts.
 */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <ToastProvider>
      <ConfirmProvider>{children}</ConfirmProvider>
    </ToastProvider>
  );
}
