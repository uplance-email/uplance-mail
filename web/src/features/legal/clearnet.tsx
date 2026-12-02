// The legal pages on the Tor onion host (docs/ARCHITECTURE.md, legal): the
// server never serves the operator data there (GET /api/legal "onion"), so
// the footers link the legal and contract pages to the clearnet site
// ("Impressum (uplance.email)") and those routes, opened on the onion
// host, show only that link (ClearnetGate.tsx, in routes.tsx). On clearnet
// everything is as before: the hooks return the path unchanged and the
// gate renders its page.

import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { isOnion } from "@/lib/env";
import { clearnetHost, clearnetHref } from "./clearnetHref";
import { useT } from "./i18n";
import type { LegalInfo } from "./types";
import "./legal.css";

// Asked once per page load, and only on the onion host.
let known: string | null = null;
let pending: Promise<string> | null = null;

function loadClearnetUrl(): Promise<string> {
  pending ??= api.get<LegalInfo>("/api/legal").then(d => d.clearnetUrl ?? "", () => "").then(u => (known = u));
  return pending;
}

/** The clearnet site's URL from the server; "" until known (and always on clearnet, where it is not needed). */
function useClearnetUrl(onion: boolean): string {
  const [url, setUrl] = useState(() => known ?? "");
  useEffect(() => {
    if (!onion || known !== null) return;
    let live = true;
    void loadClearnetUrl().then(u => { if (live) setUrl(u); });
    return () => { live = false; };
  }, [onion]);
  return url;
}

/**
 * The href of a legal page: path unchanged on clearnet; on the onion host the
 * absolute URL on the clearnet site (https://uplance.email until the
 * server named its own). Use a plain <a href> for it, not a router Link.
 */
export function useLegalHref(): (path: string) => string {
  const onion = isOnion();
  const url = useClearnetUrl(onion);
  return (path: string) => clearnetHref(path, onion, url);
}

/** A link's label: unchanged on clearnet; "Impressum (uplance.email)" on the onion host. */
export function useOnionLabel(): (label: string) => string {
  const t = useT();
  const onion = isOnion();
  const url = useClearnetUrl(onion);
  return (label: string) => (onion ? t("onion.label", { label, host: clearnetHost(url) }) : label);
}

/** A router Link on clearnet; on the onion host a plain link to the page on the clearnet site, labelled so. */
export function ClearnetLink({ to, className, children }: { to: string; className?: string; children: string }) {
  const href = useLegalHref();
  const label = useOnionLabel();
  if (!isOnion()) return <Link to={to} className={className}>{children}</Link>;
  return <a href={href(to)} className={className}>{label(children)}</a>;
}
