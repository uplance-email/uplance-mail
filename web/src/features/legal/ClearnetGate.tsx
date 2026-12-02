// The stand-in for a legal or contract page on the Tor onion host (see
// clearnet.tsx). Its own module: it pulls in the auth layout, whose footer
// imports clearnet.tsx itself.

import type { ReactNode } from "react";
import { useLocation } from "react-router";
import { AuthCard, AuthLayout } from "@/components/shell";
import { BRAND } from "@/lib/brand";
import { isOnion } from "@/lib/env";
import { useLegalHref } from "./clearnet";
import { useT } from "./i18n";
import "./legal.css";

/**
 * Wraps a route's page: on the onion host only a short page with the link to
 * the same page on the clearnet site (the page itself, and its chunk, never
 * load there); on clearnet the page.
 */
export function ClearnetGate({ children }: { children: ReactNode }) {
  if (!isOnion()) return children;
  return <OnionGatePage />;
}

function OnionGatePage() {
  const t = useT();
  const href = useLegalHref();
  const { pathname, search } = useLocation();
  const target = href(pathname + search);
  return (
    <AuthLayout>
      <title>{`${t("onion.gateTitle")} · ${BRAND}`}</title>
      <AuthCard title={t("onion.gateTitle")}>
        <p className="legal-onion-gate">
          {t("onion.gateText", { host: new URL(target).host })}{" "}
          <a href={target}>{target}</a>
        </p>
      </AuthCard>
    </AuthLayout>
  );
}
