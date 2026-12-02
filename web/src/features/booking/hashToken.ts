// The token of a link from a booking mail (/book/cancel, /book/confirm,
// /book/optout). It sits in the URL fragment, so it is never sent to the
// server as part of a URL (logs, referrers); it is read once, removed from
// the address bar (history, bookmarks, screen sharing) and then sent only in
// a request body.

import { useEffect, useState } from "react";

function readToken(): string {
  try { return decodeURIComponent(window.location.hash.replace(/^#/, "")).trim(); } catch { return ""; }
}

/** The fragment's token ("" when there is none); the fragment is cleared after the first render. */
export function useHashToken(): string {
  const [token] = useState(readToken);
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  }, []);
  return token;
}
