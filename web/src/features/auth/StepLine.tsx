import type { Step } from "@/crypto/unlock";
import { useT } from "./i18n";

const LABEL = {
  derive: "step.derive",
  unlock: "step.unlock",
  setup: "step.setup",
} as const satisfies Record<Step, string>;

/**
 * The short muted line under a submit button while the browser works on the
 * keys (docs/E2EE.md, sign-in v2): deriving takes about a second, making a
 * new account key a little longer. Renders nothing between steps.
 */
export function StepLine({ step }: { step: Step | null }) {
  const t = useT();
  if (!step) return null;
  return (
    <p className="muted" role="status" aria-live="polite" style={{ margin: 0, textAlign: "center", fontSize: "0.85rem" }}>
      {t(LABEL[step])}
    </p>
  );
}
