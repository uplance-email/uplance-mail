// Free/busy after unlocking (main bundle, mounted once in App.tsx). When the
// tab's keys become available for a signed-in user, it asks for the booking
// pages and, only if one uses busy times that were last sent more than 30
// minutes ago (or never), loads freebusy.ts on demand, so the calendar's
// code and WebAssembly load only for those users. Silent on errors.

import { useEffect } from "react";
import { api, useSession } from "@/api";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import type { PageList } from "./types";

const STALE = 30 * 60_000;
/** Do not ask the server again within this time (several keyring changes in a row). */
const QUIET = 60_000;

export function BookingSync() {
  const { status } = useSession();
  useEffect(() => {
    if (status !== "authenticated") return;
    let last = 0;
    const check = () => {
      if (!getKeyring()?.keys.length || Date.now() - last < QUIET) return;
      last = Date.now();
      api.get<PageList>("/api/booking/pages")
        .then(r => {
          const now = Date.now();
          const stale = (r?.items ?? []).filter(p => p.freeBusy && (!p.busyUpdatedAt || now - Date.parse(p.busyUpdatedAt) > STALE));
          if (stale.length === 0) return;
          return import("./freebusy").then(m => m.syncFreeBusy(false, r.items));
        })
        .catch(e => console.debug("booking: free/busy check skipped", e));
    };
    check();
    return onKeyringChange(check);
  }, [status]);
  return null;
}
