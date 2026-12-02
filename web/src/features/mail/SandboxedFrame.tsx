import { useMemo, type CSSProperties } from "react";
import { dom, htmlPolicy } from "@/lib/tt";

// The only holder of the uplance-frame policy (lib/tt.ts): it trusts a whole
// document, and that is safe only as the srcdoc of an iframe that runs
// nothing and has an origin of its own. So the policy stays in this module
// and only ever lands in the iframe below, whose sandbox is fixed here.
const framePolicy = htmlPolicy("uplance-frame");

/**
 * A message frame: doc (frameDocument in util.ts, or the support desk's own)
 * in an iframe sandboxed without allow-scripts and allow-same-origin, so the
 * content cannot run script or reach the app; links open in a new tab
 * without a referrer. The trusted value lives only while the frame is
 * mounted (nothing decrypted stays in memory after it, docs/E2EE.md) and
 * stays the same object for the same doc, since React compares srcDoc by
 * identity and a new value would reload the frame.
 */
export function SandboxedFrame({ doc, title, className, style }: { doc: string; title: string; className?: string; style?: CSSProperties }) {
  const srcdoc = useMemo(() => framePolicy(doc), [doc]);
  return (
    <iframe
      className={className}
      title={title}
      sandbox="allow-popups allow-popups-to-escape-sandbox"
      referrerPolicy="no-referrer"
      srcDoc={dom(srcdoc)}
      style={style}
    />
  );
}
