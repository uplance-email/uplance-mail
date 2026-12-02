import { Page } from "@/components/shell";
import { BRAND } from "@/lib/brand";
import { UiKit } from "./UiKit";

/** The primitives in the real page frame: the visual reference for new pages. */
export function UiPage() {
  return (
    <Page width="wide" back={{ href: "/", label: "Home" }}>
      <title>{`UI kit · ${BRAND}`}</title>
      <UiKit />
    </Page>
  );
}
